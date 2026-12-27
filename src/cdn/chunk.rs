//! Depot chunk pipeline: AES-256 decrypt → compression container detect → decompress →
//! Adler-32 (seed 0) verify. Byte-compatible with SteamKit's `DepotChunk.Process`.
//!
//! Container formats (all little-endian):
//!
//! ```text
//! encrypted chunk  = AES256-ECB(key, iv) ++ AES256-CBC(key, iv, ciphertext, PKCS7)
//! decrypted chunk  = VZstd | VZip | zip
//!   VZstd = u32 "VSZa" ++ u32 crc32 ++ zstd-frame ++ u32 crc32 ++ u32 size ++ u32 ++ "zsv"
//!   VZip  = u16 "VZ" ++ u8 'a' ++ u32 crc/timestamp ++ u8 lzma-props ++ u32 dict-size
//!           ++ raw-lzma ++ u32 crc32 ++ i32 size ++ u16 "zv"
//!   zip   = regular PK zip archive with exactly one entry
//! ```

use std::io::{Cursor, Read};
use std::sync::Mutex;

use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use cbc::cipher::block_padding::Pkcs7;

use crate::error::{Error, Result};
use crate::util;

const VZSTD_MAGIC_LE: u32 = 0x615A_5356; // bytes "VSZa"
const VZIP_FOOTER_LE: u16 = 0x767A; // bytes "zv"

/// Reusable per-worker scratch state for [`process_chunk_at`].
///
/// Without reuse, every chunk of a depot would allocate and free the same multi-megabyte
/// buffers (AES-CBC plaintext, decompressed output) plus a fresh zstd decompression context.
/// Instances live inside a download-scoped [`ScratchPool`] rather than `thread_local!`: Tokio's
/// blocking pool can temporarily grow to many OS threads across mixed I/O work, and pinning a
/// multi-megabyte buffer to every blocking thread would retain hundreds of MiB until those
/// threads idle-exit (a real hazard in long-lived GUIs and on Android). With a scoped pool, at
/// most as many scratch states as concurrent chunk workers are ever allocated, and every byte is
/// freed as soon as the depot finishes.
struct ChunkScratch {
    /// AES-CBC plaintext - the still container-framed payload, grown to fit and retained.
    plain: Vec<u8>,
    /// Decompressed chunk content, sized to the container's declared output length.
    out: Vec<u8>,
    /// Reusable zstd decompression context.
    dctx: zstd::bulk::Decompressor<'static>,
}

impl ChunkScratch {
    fn new() -> Self {
        ChunkScratch {
            plain: Vec::new(),
            out: Vec::new(),
            dctx: zstd::bulk::Decompressor::new().expect("zstd DCtx"),
        }
    }
}

/// Download-scoped pool of reusable [`ChunkScratch`] instances.
///
/// The mutex is only held for an O(1) `Vec::pop` / `Vec::push` around each ~1 MiB chunk, so
/// contention is negligible while total memory stays bounded to the active chunk worker count
/// and is reclaimed immediately when the pool drops.
#[derive(Default)]
pub(crate) struct ScratchPool {
    items: Mutex<Vec<ChunkScratch>>,
}

impl ScratchPool {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn checkout(&self) -> ChunkScratch {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_else(ChunkScratch::new)
    }

    fn checkin(&self, scratch: ChunkScratch) {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(scratch);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Why a downloaded chunk could not be turned into file content, classified for the CDN retry
/// loop ([`super::client::CdnClient::fetch_chunk`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChunkFailureKind {
    /// The body decrypted but its content is bad (container framing, decompression, size,
    /// Adler-32): a corrupt server response - another server may well have a good copy.
    Corrupt,
    /// AES-CBC/PKCS7 decryption failed. Almost always a wrong depot key - which no server can
    /// fix - but a corrupted last block looks the same, so the retry loop allows exactly one
    /// more server before giving up.
    Decrypt,
    /// Local failure (writing the chunk to disk): never a server's fault.
    Local,
}

/// A chunk processing error plus its retry classification.
#[derive(Debug)]
pub(crate) struct ChunkFailure {
    pub(crate) kind: ChunkFailureKind,
    pub(crate) error: Error,
}

impl From<Error> for ChunkFailure {
    /// Content errors (the default inside [`process_into`]) are server-side corruption.
    fn from(error: Error) -> Self {
        ChunkFailure {
            kind: ChunkFailureKind::Corrupt,
            error,
        }
    }
}

/// Convenience wrapper that returns the decompressed chunk instead of writing it to a file.
///
/// Convenient for round-trip fixtures (and for callers that want the chunk in memory); the
/// download engine itself uses [`process_chunk_at`], which skips this copy entirely.
#[cfg(test)]
pub(crate) fn process_chunk(
    raw: &[u8],
    depot_key: &[u8; 32],
    expected_len: u32,
    expected_adler32: u32,
    chunk_id_hex: &str,
) -> Result<Vec<u8>> {
    let mut scratch = ChunkScratch::new();
    process_into(
        &mut scratch,
        raw,
        depot_key,
        expected_len,
        expected_adler32,
        chunk_id_hex,
    )
    .map_err(|failure| failure.error)?;
    Ok(scratch.out)
}

/// Process a chunk and write it straight to its final offset(s) in `file`.
///
/// This is the engine's hot path: compared to [`process_chunk`], it skips the copy of the
/// decompressed output out of the scratch buffer, so a chunk is decrypted, decompressed and
/// written with no allocation beyond its network body. A chunk that occurs several times in
/// the same file is processed once and written to every offset in `offsets`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_chunk_at(
    pool: &ScratchPool,
    raw: &[u8],
    depot_key: &[u8; 32],
    expected_len: u32,
    expected_adler32: u32,
    chunk_id_hex: &str,
    file: &std::fs::File,
    offsets: &[u64],
) -> std::result::Result<(), ChunkFailure> {
    struct ReturnOnDrop<'a> {
        pool: &'a ScratchPool,
        scratch: Option<ChunkScratch>,
    }

    impl Drop for ReturnOnDrop<'_> {
        fn drop(&mut self) {
            if !std::thread::panicking()
                && let Some(scratch) = self.scratch.take()
            {
                self.pool.checkin(scratch);
            }
        }
    }

    let mut guard = ReturnOnDrop {
        pool,
        scratch: Some(pool.checkout()),
    };
    let scratch = guard.scratch.as_mut().expect("checked out scratch");
    process_into(
        scratch,
        raw,
        depot_key,
        expected_len,
        expected_adler32,
        chunk_id_hex,
    )?;
    for &offset in offsets {
        crate::fileio::write_at(file, &scratch.out, offset).map_err(|e| ChunkFailure {
            kind: ChunkFailureKind::Local,
            error: Error::Io(e),
        })?;
    }
    Ok(())
}

/// The shared body of [`process_chunk`] and [`process_chunk_at`]: decrypt, decompress and
/// verify, leaving the decompressed chunk in `scratch.out`.
fn process_into(
    scratch: &mut ChunkScratch,
    raw: &[u8],
    depot_key: &[u8; 32],
    expected_len: u32,
    expected_adler32: u32,
    chunk_id_hex: &str,
) -> std::result::Result<(), ChunkFailure> {
    let chunk_err = |reason: String| Error::Chunk {
        chunk_id: chunk_id_hex.to_owned(),
        reason,
    };

    if raw.len() < 32 || !(raw.len() - 16).is_multiple_of(16) {
        return Err(chunk_err(format!(
            "downloaded {} bytes; not a valid encrypted chunk",
            raw.len()
        ))
        .into());
    }

    // 1. Decrypt: first 16 bytes are the ECB-encrypted IV, remainder is CBC/PKCS7.
    let cipher = aes::Aes256::new_from_slice(depot_key).expect("32-byte key enforced by type");
    let mut iv: [u8; 16] = raw[..16].try_into().expect("16-byte slice");
    cipher.decrypt_block((&mut iv).into());

    // The body is decrypted in place into the retained scratch buffer. `clear` + `reserve_exact`
    // keeps capacity tight (~1 MiB instead of doubling to 2 MiB on minor size bumps) without the
    // redundant zero-fill a `resize` would pay for.
    let body = &raw[16..];
    let plain = &mut scratch.plain;
    plain.clear();
    if plain.capacity() < body.len() {
        plain.reserve_exact(body.len());
    }
    plain.extend_from_slice(body);
    let decrypted_len = cbc::Decryptor::<aes::Aes256>::new_from_slices(depot_key, &iv)
        .expect("key/iv sizes")
        .decrypt_padded::<Pkcs7>(plain)
        .map_err(|_| ChunkFailure {
            kind: ChunkFailureKind::Decrypt,
            error: chunk_err("CBC decrypt failed (wrong depot key?)".to_owned()),
        })?
        .len();
    let decrypted = &plain[..decrypted_len];

    // 2. Decompress by container magic, into the retained output buffer.
    let out = &mut scratch.out;
    if decrypted.starts_with(b"VSZa") {
        decompress_vzstd(decrypted, expected_len, out, &mut scratch.dctx, &chunk_err)?
    } else if decrypted.starts_with(b"VZa") {
        decompress_vzip(decrypted, expected_len, out, &chunk_err)?
    } else if decrypted.starts_with(b"PK\x03\x04") {
        decompress_zip(decrypted, out, &chunk_err)?
    } else {
        // No known container: the plaintext is garbage. With a wrong key, PKCS7 padding
        // happens to validate about 1 time in 256 and lands here - so classify it like a
        // decrypt failure, not as plain server corruption.
        let reason = if decrypted.len() >= 4 {
            format!(
                "unexpected compression magic 0x{} (wrong depot key?)",
                util::to_hex_lower(&decrypted[..4])
            )
        } else {
            format!("only {} bytes after decrypt", decrypted.len())
        };
        return Err(ChunkFailure {
            kind: ChunkFailureKind::Decrypt,
            error: chunk_err(reason),
        });
    }

    // 3. Verify against the manifest's expectations.
    if out.len() != expected_len as usize {
        return Err(chunk_err(format!(
            "decompressed to {} bytes, expected {expected_len}",
            out.len()
        ))
        .into());
    }
    let actual = crate::util::adler32_seed0(out);
    if actual != expected_adler32 {
        return Err(Error::Checksum {
            chunk_id: chunk_id_hex.to_owned(),
            expected: expected_adler32,
            actual,
        }
        .into());
    }
    Ok(())
}

fn decompress_vzstd(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    dctx: &mut zstd::bulk::Decompressor<'_>,
    err: &dyn Fn(String) -> Error,
) -> Result<()> {
    // header(8) + frame(≥1) + footer(15)
    if data.len() < 8 + 15 + 1 {
        return Err(err("VZstd data too short".to_owned()));
    }
    if u32::from_le_bytes(data[0..4].try_into().expect("4 bytes")) != VZSTD_MAGIC_LE {
        return Err(err("missing VZstd header".to_owned()));
    }
    let total = data.len();
    if !data.ends_with(b"zsv") {
        return Err(err("missing VZstd footer".to_owned()));
    }
    let frame = &data[8..total - 15];
    let size_decompressed =
        u32::from_le_bytes(data[total - 11..total - 7].try_into().expect("4 bytes"));
    if size_decompressed != expected_len {
        return Err(err(format!(
            "VZstd footer declares {size_decompressed} bytes, expected {expected_len}"
        )));
    }
    let target = size_decompressed as usize;

    // The footer declares the exact output size (verified against the manifest above), so
    // the destination is reserved to it once instead of grown by doubling through an 8 KiB
    // `io::copy` loop - measured 1.6x faster per MiB. zstd sees `capacity`, not `len`, so
    // a cleared buffer is reused as-is.
    out.clear();
    if out.capacity() < target {
        out.reserve_exact(target);
    }
    let written = dctx
        .decompress_to_buffer(frame, &mut *out)
        .map_err(|e| err(format!("zstd decompress failed: {e}")))?;
    if written != target {
        return Err(err(format!(
            "zstd produced {written} bytes, footer says {size_decompressed}"
        )));
    }
    Ok(())
}

fn decompress_vzip(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    err: &dyn Fn(String) -> Error,
) -> Result<()> {
    // header(7) + props(5) + lzma(≥1) + footer(10)
    if data.len() < 7 + 5 + 1 + 10 {
        return Err(err("VZip data too short".to_owned()));
    }
    if &data[0..2] != b"VZ" || data[2] != b'a' {
        return Err(err("missing VZip header".to_owned()));
    }
    // data[3..7] = creation timestamp or secondary CRC - meaning varies, never needed.

    // 5 bytes of LZMA properties: one packed lc/lp/pb byte + u32 dictionary size.
    // Reject >= 225 before constructing `LzmaDecoder`, because `lzma-rs` asserts `pb <= 4`
    // and panics instead of returning an error.
    let props_byte = data[7];
    if props_byte >= 225 {
        return Err(err(format!("invalid LZMA properties byte {props_byte}")));
    }
    let lc = u32::from(props_byte % 9);
    let remainder = u32::from(props_byte / 9);
    let lp = remainder % 5;
    let pb = remainder / 5;

    let total = data.len();
    if u16::from_le_bytes(data[total - 2..].try_into().expect("2 bytes")) != VZIP_FOOTER_LE {
        return Err(err("missing VZip footer".to_owned()));
    }
    // Footer (10 bytes from the end): crc32 ++ i32 size ++ "zv".
    let size_decompressed =
        i32::from_le_bytes(data[total - 6..total - 2].try_into().expect("4 bytes"));
    if size_decompressed < 0 {
        return Err(err("VZip declares a negative output size".to_owned()));
    }
    let size_decompressed = size_decompressed as u32;
    if size_decompressed != expected_len {
        return Err(err(format!(
            "VZip footer declares {size_decompressed} bytes, expected {expected_len}"
        )));
    }
    let dict_cap = expected_len.max(4096);
    let dict_size = u32::from_le_bytes(data[8..12].try_into().expect("4 bytes"))
        .max(4096)
        .min(dict_cap);
    let lzma_payload = &data[12..total - 10];

    use lzma_rs::decompress::raw::{LzmaDecoder, LzmaParams, LzmaProperties};
    let params = LzmaParams::new(
        LzmaProperties { lc, lp, pb },
        dict_size,
        Some(u64::from(size_decompressed)),
    );
    let mut decoder = LzmaDecoder::new(params, Some(dict_cap as usize))
        .map_err(|e| err(format!("lzma init failed: {e}")))?;

    // Appends from offset 0 through `Write`, so the retained capacity is reused for free.
    // `&[u8]` is already a `BufRead`; wrapping it in a `BufReader` would only add a copy.
    out.clear();
    // Reserve the declared size up front (already verified against the manifest, still
    // capped) so the decoder does not grow the buffer by doubling.
    let cap = (size_decompressed as usize).min(16 * 1024 * 1024);
    if out.capacity() < cap {
        out.reserve_exact(cap);
    }
    let mut input = lzma_payload;
    decoder
        .decompress(&mut input, out)
        .map_err(|e| err(format!("lzma decompress failed: {e}")))?;
    if out.len() != size_decompressed as usize {
        return Err(err(format!(
            "lzma produced {} bytes, footer says {size_decompressed}",
            out.len()
        )));
    }
    Ok(())
}

fn decompress_zip(data: &[u8], out: &mut Vec<u8>, err: &dyn Fn(String) -> Error) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if archive.len() != 1 {
        return Err(err(format!(
            "zip chunk contains {} entries, expected 1",
            archive.len()
        )));
    }
    out.clear();
    archive
        .by_index(0)
        .map_err(|e| err(format!("zip container corrupt: {e}")))?
        .read_to_end(out)
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    //! Round-trip fixtures: compress + encrypt data exactly the way Steam serves it, then make
    //! sure [`process_chunk`] comes back to the original bytes - for all three containers.

    use super::*;
    use aes::cipher::BlockCipherEncrypt;
    use cbc::cipher::BlockModeEncrypt;
    use lzma_rs::compress::{Options as LzmaOptions, UnpackedSize};

    #[derive(Clone, Copy)]
    pub(crate) enum PackMode {
        Zstd,
        Lzma,
        Zip,
    }

    fn crc32(data: &[u8]) -> u32 {
        crc32fast::hash(data)
    }

    fn vzstd_pack(content: &[u8]) -> Vec<u8> {
        let frame = zstd::encode_all(content, 3).expect("zstd encode");
        let crc = crc32(content);
        let size = (content.len() as u32).to_le_bytes();
        let mut out = Vec::with_capacity(frame.len() + 23);
        out.extend_from_slice(&VZSTD_MAGIC_LE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&frame);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size);
        out.extend_from_slice(&[0; 4]); // third footer word, never read by decoders
        out.extend_from_slice(b"zsv");
        out
    }

    fn vzip_pack(content: &[u8]) -> Vec<u8> {
        // Produce a proper .lzma stream and reuse its 13-byte header fields, then strip the
        // header to get the raw LZMA bitstream VZip expects.
        let mut full = Vec::new();
        lzma_rs::lzma_compress_with_options(
            &mut &content[..],
            &mut full,
            &LzmaOptions {
                unpacked_size: UnpackedSize::WriteToHeader(Some(content.len() as u64)),
            },
        )
        .expect("lzma encode");
        let props_byte = full[0];
        let dict_size = &full[1..5];
        let raw_lzma = &full[13..];

        let mut out = Vec::new();
        out.extend_from_slice(b"VZ");
        out.push(b'a');
        out.extend_from_slice(&crc32(content).to_le_bytes());
        out.push(props_byte);
        out.extend_from_slice(dict_size);
        out.extend_from_slice(raw_lzma);
        out.extend_from_slice(&crc32(content).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&VZIP_FOOTER_LE.to_le_bytes());
        out
    }

    fn zip_pack(content: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut zipped = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(&mut zipped));
            writer
                .start_file("chunk", zip::write::SimpleFileOptions::default())
                .expect("zip entry");
            writer.write_all(content).expect("zip write");
            writer.finish().expect("zip finish");
        }
        zipped
    }

    /// AES-encrypt `data` exactly like Steam's chunk store: ECB-encrypted IV prefix, then
    /// CBC/PKCS7.
    pub(crate) fn encrypt_steam_style(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
        let iv: [u8; 16] = [0x24; 16];
        let mut encrypted_iv = iv;
        aes::Aes256::new_from_slice(key)
            .expect("key size")
            .encrypt_block((&mut encrypted_iv).into());

        let encrypted = cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &iv)
            .expect("key/iv sizes")
            .encrypt_padded_vec::<Pkcs7>(data);

        let mut out = encrypted_iv.to_vec();
        out.extend_from_slice(&encrypted);
        out
    }

    /// Full round-trip helper: pick a container, compress, encrypt.
    pub(crate) fn pack_chunk(content: &[u8], key: &[u8; 32], mode: PackMode) -> Vec<u8> {
        let compressed = match mode {
            PackMode::Zstd => vzstd_pack(content),
            PackMode::Lzma => vzip_pack(content),
            PackMode::Zip => zip_pack(content),
        };
        encrypt_steam_style(&compressed, key)
    }

    #[test]
    fn roundtrip_all_containers() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..50_000u32).map(|i| (i % 250) as u8).collect();
        let adler = crate::util::adler32_seed0(&content);

        for mode in [PackMode::Zstd, PackMode::Lzma, PackMode::Zip] {
            let packed = pack_chunk(&content, &key, mode);
            let out = process_chunk(&packed, &key, content.len() as u32, adler, "test")
                .expect("roundtrip");
            assert_eq!(out, content);
        }
    }

    #[test]
    fn wrong_key_fails() {
        let content = b"hello steam".to_vec();
        let adler = crate::util::adler32_seed0(&content);
        let packed = pack_chunk(&content, &[0x42; 32], PackMode::Zstd);
        assert!(process_chunk(&packed, &[0x11; 32], content.len() as u32, adler, "x").is_err());
    }

    #[test]
    fn corrupt_checksum_fails_with_checksum_error() {
        let key = [0x42; 32];
        let content = b"checksumme".to_vec();
        let packed = pack_chunk(&content, &key, PackMode::Zip);
        // Correct size, wrong adler.
        let err = process_chunk(&packed, &key, content.len() as u32, 0xDEADBEEF, "c")
            .expect_err("checksum must fail");
        assert!(matches!(err, Error::Checksum { .. }));
    }

    #[test]
    fn vzstd_rejects_short_and_corrupt_inputs() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..20_000u32)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let adler = crate::util::adler32_seed0(&content);
        let expected_len = content.len() as u32;
        let valid = vzstd_pack(&content);

        // Short payload (< 24 bytes) starting with VZstd magic.
        let mut short = vec![0u8; 22];
        short[..4].copy_from_slice(b"VSZa");
        let err = process_chunk(
            &encrypt_steam_style(&short, &key),
            &key,
            expected_len,
            adler,
            "vzstd-short",
        )
        .expect_err("short VZstd must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Corrupt "zsv" footer magic.
        let mut bad_footer = valid.clone();
        let last = bad_footer.len() - 1;
        bad_footer[last] ^= 0xFF;
        let err = process_chunk(
            &encrypt_steam_style(&bad_footer, &key),
            &key,
            expected_len,
            adler,
            "vzstd-footer",
        )
        .expect_err("bad VZstd footer must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Drop the middle third of the zstd frame while preserving header and footer.
        let frame_start = 8;
        let frame_end = valid.len() - 15;
        let frame_len = frame_end - frame_start;
        let third = frame_len / 3;
        let mut truncated_frame = Vec::new();
        truncated_frame.extend_from_slice(&valid[..frame_start + third]);
        truncated_frame.extend_from_slice(&valid[frame_start + third * 2..]);
        let err = process_chunk(
            &encrypt_steam_style(&truncated_frame, &key),
            &key,
            expected_len,
            adler,
            "vzstd-trunc-frame",
        )
        .expect_err("truncated zstd frame must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Corrupt zstd frame magic byte.
        let mut bad_magic = valid.clone();
        bad_magic[8] ^= 0xFF;
        let err = process_chunk(
            &encrypt_steam_style(&bad_magic, &key),
            &key,
            expected_len,
            adler,
            "vzstd-frame-magic",
        )
        .expect_err("corrupt zstd frame magic must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Bogus u32::MAX decompressed size in footer must fail cleanly without OOM.
        let mut huge_size = valid.clone();
        let total = huge_size.len();
        huge_size[total - 11..total - 7].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&huge_size, &key),
            &key,
            expected_len,
            adler,
            "vzstd-huge-size",
        )
        .expect_err("mismatched huge VZstd footer size must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Flip a byte in the middle of the encrypted chunk.
        let mut flipped = encrypt_steam_style(&valid, &key);
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x55;
        let err = process_chunk(&flipped, &key, expected_len, adler, "vzstd-flipped")
            .expect_err("corrupt ciphertext must fail");
        assert!(matches!(err, Error::Chunk { .. } | Error::Checksum { .. }));
    }

    #[test]
    fn vzip_rejects_invalid_props_without_panicking() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let adler = crate::util::adler32_seed0(&content);
        let expected_len = content.len() as u32;
        let valid = vzip_pack(&content);

        for invalid_props in [225u8, 255u8] {
            let mut bad = valid.clone();
            bad[7] = invalid_props;
            let err = process_chunk(
                &encrypt_steam_style(&bad, &key),
                &key,
                expected_len,
                adler,
                "vzip-bad-props",
            )
            .expect_err("invalid LZMA properties byte must return Err without panicking");
            assert!(matches!(err, Error::Chunk { .. }));
        }
    }

    #[test]
    fn vzip_accepts_small_dict_size() {
        let key = [0x42; 32];
        // Keep content < 4096 bytes so all back-references stay valid when dict_size is raised
        // to the 4096-byte minimum.
        let content: Vec<u8> = (0..512u32).map(|i| ((i * 13) % 251) as u8).collect();
        let adler = crate::util::adler32_seed0(&content);
        let expected_len = content.len() as u32;
        let valid = vzip_pack(&content);

        for small_dict in [0u32, 1024u32] {
            let mut tweaked = valid.clone();
            tweaked[8..12].copy_from_slice(&small_dict.to_le_bytes());
            let out = process_chunk(
                &encrypt_steam_style(&tweaked, &key),
                &key,
                expected_len,
                adler,
                "vzip-small-dict",
            )
            .expect("small dict_size should be raised to 4096");
            assert_eq!(out, content);
        }
    }

    #[test]
    fn vzip_rejects_short_and_corrupt_inputs() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..4096u32)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 1)) & 0xFF) as u8)
            .collect();
        let adler = crate::util::adler32_seed0(&content);
        let expected_len = content.len() as u32;
        let valid = vzip_pack(&content);

        // Short payload (< 23 bytes) starting with VZip magic.
        let mut short = vec![0u8; 22];
        short[..3].copy_from_slice(b"VZa");
        let err = process_chunk(
            &encrypt_steam_style(&short, &key),
            &key,
            expected_len,
            adler,
            "vzip-short",
        )
        .expect_err("short VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Corrupt "zv" footer magic.
        let mut bad_footer = valid.clone();
        let last = bad_footer.len() - 1;
        bad_footer[last] ^= 0xFF;
        let err = process_chunk(
            &encrypt_steam_style(&bad_footer, &key),
            &key,
            expected_len,
            adler,
            "vzip-footer",
        )
        .expect_err("bad VZip footer must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Negative declared size (-1).
        let mut neg_size = valid.clone();
        let total = neg_size.len();
        neg_size[total - 6..total - 2].copy_from_slice(&(-1i32).to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&neg_size, &key),
            &key,
            expected_len,
            adler,
            "vzip-neg-size",
        )
        .expect_err("negative VZip size must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Mismatched declared sizes (expected_len + 1 and i32::MAX).
        for bogus_size in [(expected_len as i32) + 1, i32::MAX] {
            let mut bad_size = valid.clone();
            let total = bad_size.len();
            bad_size[total - 6..total - 2].copy_from_slice(&bogus_size.to_le_bytes());
            let err = process_chunk(
                &encrypt_steam_style(&bad_size, &key),
                &key,
                expected_len,
                adler,
                "vzip-bad-size",
            )
            .expect_err("mismatched VZip footer size must fail");
            assert!(matches!(err, Error::Chunk { .. }));
        }

        // Truncated LZMA streams: 4 bytes only, and half-truncated stream.
        let payload_len = valid.len() - 12 - 10;
        for keep in [4usize, payload_len / 2] {
            let mut truncated = Vec::new();
            truncated.extend_from_slice(&valid[..12 + keep]);
            truncated.extend_from_slice(&valid[valid.len() - 10..]);
            let err = process_chunk(
                &encrypt_steam_style(&truncated, &key),
                &key,
                expected_len,
                adler,
                "vzip-trunc-stream",
            )
            .expect_err("truncated VZip LZMA stream must fail");
            assert!(matches!(err, Error::Chunk { .. }));
        }
    }

    #[test]
    fn short_decrypted_payload_rejected_cleanly() {
        let key = [0x42; 32];
        for short_plain in [b"short10byt".as_slice(), b"ab".as_slice()] {
            let packed = encrypt_steam_style(short_plain, &key);
            let err = process_chunk(&packed, &key, 100, 0, "short-plain")
                .expect_err("short decrypted payload must fail");
            assert!(matches!(err, Error::Chunk { .. }));
        }
    }

    #[test]
    fn scratch_pool_reuses_buffers_across_success_and_error() {
        let pool = ScratchPool::new();
        assert_eq!(pool.len(), 0);

        let key = [0x42; 32];
        let content: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
        let adler = crate::util::adler32_seed0(&content);
        let packed = pack_chunk(&content, &key, PackMode::Zstd);

        let file = tempfile::tempfile().expect("temp file");
        // Multiple sequential calls reuse a single pooled scratch instance.
        for _ in 0..4 {
            process_chunk_at(
                &pool,
                &packed,
                &key,
                content.len() as u32,
                adler,
                "reuse-ok",
                &file,
                &[0],
            )
            .expect("ok");
            assert_eq!(pool.len(), 1);
        }

        // A failing call (wrong key) still returns its scratch buffer to the pool.
        let err = process_chunk_at(
            &pool,
            &packed,
            &[0x11; 32],
            content.len() as u32,
            adler,
            "reuse-err",
            &file,
            &[0],
        )
        .expect_err("wrong key must fail");
        assert_eq!(err.kind, ChunkFailureKind::Decrypt);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn scratch_pool_bounds_allocations_under_concurrency() {
        let pool = std::sync::Arc::new(ScratchPool::new());
        let key = [0x42; 32];
        let content: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
        let content_len = content.len();
        let adler = crate::util::adler32_seed0(&content);
        let packed = std::sync::Arc::new(pack_chunk(&content, &key, PackMode::Zstd));
        let file = std::sync::Arc::new(tempfile::tempfile().expect("temp file"));

        const WORKERS: usize = 4;
        const CHUNKS_PER_WORKER: usize = 8;
        let handles: Vec<_> = (0..WORKERS)
            .map(|worker| {
                let pool = std::sync::Arc::clone(&pool);
                let packed = std::sync::Arc::clone(&packed);
                let file = std::sync::Arc::clone(&file);
                std::thread::spawn(move || {
                    let offset = (worker * content_len) as u64;
                    for _ in 0..CHUNKS_PER_WORKER {
                        process_chunk_at(
                            &pool,
                            &packed,
                            &key,
                            content_len as u32,
                            adler,
                            "concurrent",
                            &file,
                            &[offset],
                        )
                        .expect("ok");
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker joined");
        }

        // Across 32 chunk decodes, the pool must never allocate more scratch buffers than
        // concurrent workers.
        assert!(
            pool.len() >= 1 && pool.len() <= WORKERS,
            "len={}",
            pool.len()
        );
    }
}
