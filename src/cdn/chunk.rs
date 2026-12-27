//! Depot chunk pipeline: AES-256 decrypt -> compression container detect -> decompress ->
//! container CRC32 + Adler-32 (seed 0) + SHA-1 verify. Byte-compatible with SteamKit's
//! `DepotChunk.Process`.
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
use std::path::Path;
use std::sync::Mutex;

use aes::cipher::{BlockCipherDecrypt, BlockModeDecrypt, InnerIvInit};
use cbc::cipher::block_padding::Pkcs7;

use crate::error::{Error, Result};
use crate::manifest::MAX_CHUNK_UNCOMPRESSED;
use crate::util;

const VZSTD_MAGIC_LE: u32 = 0x615A_5356; // bytes "VSZa"
const VZIP_FOOTER_LE: u16 = 0x767A; // bytes "zv"

/// Coarse growth step for scratch buffers (avoids progressive `realloc` churn climbing toward
/// 1 MiB without doubling past standard chunk sizes).
const SCRATCH_GROW_STEP: usize = 256 * 1024;
/// Standard Steam chunk ceiling for rounded allocation.
const STANDARD_CHUNK_CAP: usize = 1024 * 1024 + 64;
/// Trim pooled scratch buffers back to empty if an outlier chunk inflated capacity past 4 MiB.
const MAX_RETAINED_SCRATCH: usize = 4 * 1024 * 1024;

/// Reusable per-worker scratch state for [`process_chunk_at`].
///
/// Lives inside a download-scoped [`ScratchPool`] rather than `thread_local!`: Tokio's
/// blocking pool can temporarily grow across mixed I/O work, and pinning multi-megabyte buffers
/// to every blocking thread would retain hundreds of MiB until those threads idle-exit. With a
/// scoped pool, at most as many scratch states as concurrent chunk workers are ever allocated,
/// oversized outlier buffers are trimmed on check-in, and every byte is freed when the depot ends.
struct ChunkScratch {
    /// AES-CBC plaintext buffer (grown monotonically, trimmed on outlier check-in).
    plain: Vec<u8>,
    /// Decompressed chunk content buffer.
    out: Vec<u8>,
    /// Lazily initialized zstd decompression context (stays `None` on VZip/Zip-only depots).
    dctx: Option<zstd::bulk::Decompressor<'static>>,
}

impl ChunkScratch {
    fn new() -> Self {
        ChunkScratch {
            plain: Vec::new(),
            out: Vec::new(),
            dctx: None,
        }
    }

    fn zstd_dctx(&mut self) -> Result<&mut zstd::bulk::Decompressor<'static>> {
        if self.dctx.is_none() {
            let dctx = zstd::bulk::Decompressor::new()
                .map_err(|e| Error::TaskFailed(format!("failed to create zstd DCtx: {e}")))?;
            self.dctx = Some(dctx);
        }
        Ok(self.dctx.as_mut().expect("just initialized"))
    }

    fn trim_outliers(&mut self) {
        if self.plain.capacity() > MAX_RETAINED_SCRATCH {
            self.plain = Vec::new();
        }
        if self.out.capacity() > MAX_RETAINED_SCRATCH {
            self.out = Vec::new();
        }
    }
}

/// Reserve at least `needed` bytes with coarse 256 KiB rounding up to ~1 MiB (preventing
/// dozens of small progressive `realloc`s while keeping memory tight around ~1 MiB).
fn reserve_chunk_buf(buf: &mut Vec<u8>, needed: usize) {
    if buf.capacity() >= needed {
        return;
    }
    let target = if needed <= STANDARD_CHUNK_CAP {
        needed
            .next_multiple_of(SCRATCH_GROW_STEP)
            .min(STANDARD_CHUNK_CAP)
    } else {
        needed
    };
    buf.reserve_exact(target.saturating_sub(buf.len()));
}

/// Download-scoped pool of reusable [`ChunkScratch`] instances.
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

    fn checkin(&self, mut scratch: ChunkScratch) {
        scratch.trim_outliers();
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
    /// checksum): a corrupt server response - another server may well have a good copy.
    Corrupt,
    /// AES-CBC/PKCS7 decryption failed. Almost always a wrong depot key - which no server can
    /// fix - but a corrupted last block looks the same, so the retry loop allows one more server
    /// before giving up.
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
#[cfg(test)]
pub(crate) fn process_chunk(
    raw: &[u8],
    depot_key: &[u8; 32],
    expected_len: u32,
    expected_adler32: u32,
    expected_sha1: &[u8; 20],
    chunk_id_hex: &str,
) -> Result<Vec<u8>> {
    use aes::cipher::KeyInit;
    let cipher = aes::Aes256Dec::new_from_slice(depot_key).expect("32-byte key");
    let mut scratch = ChunkScratch::new();
    process_into(
        &mut scratch,
        raw,
        &cipher,
        expected_len,
        expected_adler32,
        expected_sha1,
        chunk_id_hex,
    )
    .map_err(|failure| failure.error)?;
    Ok(scratch.out)
}

/// Process a chunk and write it straight to its final offset(s) in `file`.
///
/// Uses a pre-expanded depot [`aes::Aes256Dec`] cipher and decrypts directly from `raw[16..]`
/// into the pooled scratch buffer (zero per-chunk key expansion, zero ciphertext `memcpy`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn process_chunk_at(
    pool: &ScratchPool,
    raw: &[u8],
    cipher: &aes::Aes256Dec,
    expected_len: u32,
    expected_adler32: u32,
    expected_sha1: &[u8; 20],
    chunk_id_hex: &str,
    file: &std::fs::File,
    file_path: &Path,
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
        cipher,
        expected_len,
        expected_adler32,
        expected_sha1,
        chunk_id_hex,
    )?;
    for &offset in offsets {
        crate::fileio::write_at(file, &scratch.out, offset).map_err(|e| ChunkFailure {
            kind: ChunkFailureKind::Local,
            error: Error::io_path(file_path)(e),
        })?;
    }
    Ok(())
}

/// The shared body of [`process_chunk`] and [`process_chunk_at`]: decrypt, decompress and
/// verify, leaving the decompressed chunk in `scratch.out`.
fn process_into(
    scratch: &mut ChunkScratch,
    raw: &[u8],
    cipher: &aes::Aes256Dec,
    expected_len: u32,
    expected_adler32: u32,
    expected_sha1: &[u8; 20],
    chunk_id_hex: &str,
) -> std::result::Result<(), ChunkFailure> {
    let chunk_err = |reason: String| Error::Chunk {
        chunk_id: chunk_id_hex.to_owned(),
        reason,
    };

    if expected_len > MAX_CHUNK_UNCOMPRESSED {
        return Err(chunk_err(format!(
            "declared uncompressed size {expected_len} exceeds limit {MAX_CHUNK_UNCOMPRESSED}"
        ))
        .into());
    }

    if raw.len() < 32 || !(raw.len() - 16).is_multiple_of(16) {
        return Err(chunk_err(format!(
            "downloaded {} bytes; not a valid encrypted chunk",
            raw.len()
        ))
        .into());
    }

    // 1. Decrypt: first 16 bytes are the ECB-encrypted IV, remainder is CBC/PKCS7 decrypted
    //    directly from `raw[16..]` into the retained scratch buffer (zero ciphertext memcpy).
    let mut iv: [u8; 16] = raw[..16].try_into().expect("16-byte slice");
    cipher.decrypt_block((&mut iv).into());

    let body = &raw[16..];
    reserve_chunk_buf(&mut scratch.plain, body.len());
    if scratch.plain.len() < body.len() {
        scratch.plain.resize(body.len(), 0);
    }
    let decrypted_len = cbc::Decryptor::inner_iv_init(cipher, &iv.into())
        .decrypt_padded_b2b::<Pkcs7>(body, &mut scratch.plain[..body.len()])
        .map_err(|_| ChunkFailure {
            kind: ChunkFailureKind::Decrypt,
            error: Error::DecryptFailed {
                chunk_id: chunk_id_hex.to_owned(),
                reason: "CBC decrypt failed (wrong depot key?)".to_owned(),
            },
        })?
        .len();

    // 2. Decompress by container magic into the retained output buffer.
    //    Split borrows explicitly so `dctx` can be lazily initialized while `plain` and `out`
    //    are borrowed cleanly.
    let decrypted = &scratch.plain[..decrypted_len];
    let magic_vzstd = decrypted.starts_with(b"VSZa");
    let magic_vzip = decrypted.starts_with(b"VZa");
    let magic_zip = decrypted.starts_with(b"PK\x03\x04");

    if magic_vzstd {
        let _ = scratch.zstd_dctx()?;
        let plain = &scratch.plain[..decrypted_len];
        let out = &mut scratch.out;
        let dctx = scratch.dctx.as_mut().expect("dctx initialized");
        decompress_vzstd(plain, expected_len, out, dctx, &chunk_err)?;
    } else if magic_vzip {
        decompress_vzip(decrypted, expected_len, &mut scratch.out, &chunk_err)?;
    } else if magic_zip {
        decompress_zip(decrypted, expected_len, &mut scratch.out, &chunk_err)?;
    } else {
        // No known container: plaintext is garbage. With a wrong key, PKCS7 padding validates
        // ~1 time in 256 and lands here - classify it as DecryptFailed rather than corruption.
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
            error: Error::DecryptFailed {
                chunk_id: chunk_id_hex.to_owned(),
                reason,
            },
        });
    }

    // 3. Verify against manifest expectations: exact length, seed-0 Adler-32, and SHA-1.
    let out = &scratch.out;
    if out.len() != expected_len as usize {
        return Err(chunk_err(format!(
            "decompressed to {} bytes, expected {expected_len}",
            out.len()
        ))
        .into());
    }
    let actual_adler = util::adler32_seed0(out);
    if actual_adler != expected_adler32 {
        return Err(Error::Checksum {
            chunk_id: chunk_id_hex.to_owned(),
            expected: expected_adler32,
            actual: actual_adler,
        }
        .into());
    }
    let actual_sha1 = util::sha1(out);
    if actual_sha1 != *expected_sha1 {
        return Err(chunk_err(format!(
            "SHA-1 mismatch: expected {chunk_id_hex}, computed {}",
            util::to_hex_lower(&actual_sha1)
        ))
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
    // header(8) + frame(>=1) + footer(15)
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
    let crc_footer = u32::from_le_bytes(data[total - 15..total - 11].try_into().expect("4 bytes"));
    let size_decompressed =
        u32::from_le_bytes(data[total - 11..total - 7].try_into().expect("4 bytes"));
    if size_decompressed != expected_len {
        return Err(err(format!(
            "VZstd footer declares {size_decompressed} bytes, expected {expected_len}"
        )));
    }
    let target = size_decompressed as usize;

    out.clear();
    reserve_chunk_buf(out, target);
    let written = dctx
        .decompress_to_buffer(frame, &mut *out)
        .map_err(|e| err(format!("zstd decompress failed: {e}")))?;
    if written != target {
        return Err(err(format!(
            "zstd produced {written} bytes, footer says {size_decompressed}"
        )));
    }
    let actual_crc = crc32fast::hash(out);
    if actual_crc != crc_footer {
        return Err(err(format!(
            "VZstd CRC32 mismatch: expected {crc_footer:08x}, computed {actual_crc:08x}"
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
    // header(7) + props(5) + lzma(>=1) + footer(10)
    if data.len() < 7 + 5 + 1 + 10 {
        return Err(err("VZip data too short".to_owned()));
    }
    if &data[0..2] != b"VZ" || data[2] != b'a' {
        return Err(err("missing VZip header".to_owned()));
    }

    let props_byte = data[7];
    if props_byte >= 225 {
        return Err(err(format!("invalid LZMA properties byte {props_byte}")));
    }

    let total = data.len();
    if u16::from_le_bytes(data[total - 2..].try_into().expect("2 bytes")) != VZIP_FOOTER_LE {
        return Err(err("missing VZip footer".to_owned()));
    }
    // Footer (10 bytes from the end): crc32 ++ i32 size ++ "zv".
    let crc_footer = u32::from_le_bytes(data[total - 10..total - 6].try_into().expect("4 bytes"));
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

    let reader = lzma_rust2::LzmaReader::new_with_props(
        lzma_payload,
        u64::from(size_decompressed),
        props_byte,
        dict_size,
        None,
    )
    .map_err(|e| err(format!("lzma init failed: {e}")))?;

    out.clear();
    reserve_chunk_buf(out, size_decompressed as usize);
    reader
        .take(u64::from(size_decompressed).saturating_add(1))
        .read_to_end(out)
        .map_err(|e| err(format!("lzma decompress failed: {e}")))?;
    if out.len() != size_decompressed as usize {
        return Err(err(format!(
            "lzma produced {} bytes, footer says {size_decompressed}",
            out.len()
        )));
    }
    let actual_crc = crc32fast::hash(out);
    if actual_crc != crc_footer {
        return Err(err(format!(
            "VZip CRC32 mismatch: expected {crc_footer:08x}, computed {actual_crc:08x}"
        )));
    }
    Ok(())
}

fn decompress_zip(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    err: &dyn Fn(String) -> Error,
) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if archive.len() != 1 {
        return Err(err(format!(
            "zip chunk contains {} entries, expected 1",
            archive.len()
        )));
    }
    let entry = archive
        .by_index(0)
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if entry.size() != u64::from(expected_len) {
        return Err(err(format!(
            "zip entry declares {} bytes, expected {expected_len}",
            entry.size()
        )));
    }
    out.clear();
    reserve_chunk_buf(out, expected_len as usize);
    entry
        .take(u64::from(expected_len).saturating_add(1))
        .read_to_end(out)
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if out.len() != expected_len as usize {
        return Err(err(format!(
            "zip decompressed to {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    //! Round-trip fixtures: compress + encrypt data exactly the way Steam serves it, then make
    //! sure [`process_chunk`] comes back to the original bytes - for all three containers.

    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit};
    use cbc::cipher::BlockModeEncrypt;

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
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(b"zsv");
        out
    }

    fn vzip_pack(content: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut full = Vec::new();
        let options = lzma_rust2::LzmaOptions::default();
        let mut writer =
            lzma_rust2::LzmaWriter::new_use_header(&mut full, &options, Some(content.len() as u64))
                .expect("lzma writer");
        writer.write_all(content).expect("lzma write");
        writer.finish().expect("lzma finish");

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
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut zipped));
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
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let hex = util::to_hex_lower(&sha);

        for mode in [PackMode::Zstd, PackMode::Lzma, PackMode::Zip] {
            let packed = pack_chunk(&content, &key, mode);
            let out = process_chunk(&packed, &key, content.len() as u32, adler, &sha, &hex)
                .expect("roundtrip");
            assert_eq!(out, content);
        }
    }

    #[test]
    fn wrong_key_returns_decrypt_failed() {
        let content = b"hello steam".to_vec();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let packed = pack_chunk(&content, &[0x42; 32], PackMode::Zstd);
        let err = process_chunk(&packed, &[0x11; 32], content.len() as u32, adler, &sha, "x")
            .expect_err("wrong key must fail");
        assert!(matches!(err, Error::DecryptFailed { .. }), "was: {err}");
        assert!(err.is_wrong_key());
    }

    #[test]
    fn corrupt_checksum_and_sha1_mismatch_fail() {
        let key = [0x42; 32];
        let content = b"checksumme".to_vec();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let packed = pack_chunk(&content, &key, PackMode::Zip);

        // Correct size, wrong adler.
        let err = process_chunk(&packed, &key, content.len() as u32, 0xDEADBEEF, &sha, "c")
            .expect_err("checksum must fail");
        assert!(matches!(err, Error::Checksum { .. }));

        // Correct size & adler, wrong SHA-1 (defeats Adler-32 forgery).
        let wrong_sha = [0xAA; 20];
        let err = process_chunk(&packed, &key, content.len() as u32, adler, &wrong_sha, "c")
            .expect_err("sha1 mismatch must fail");
        assert!(matches!(err, Error::Chunk { .. }));
    }

    #[test]
    fn zip_bomb_and_size_mismatch_are_rejected_without_oom() {
        let key = [0x42; 32];
        // A 512 KiB all-zero zip compresses to a few hundred bytes, while manifest expects 64 B.
        let bomb = vec![0u8; 512 * 1024];
        let packed = pack_chunk(&bomb, &key, PackMode::Zip);
        let expected_small = [0u8; 64];
        let err = process_chunk(
            &packed,
            &key,
            64,
            util::adler32_seed0(&expected_small),
            &util::sha1(&expected_small),
            "zip-bomb",
        )
        .expect_err("oversized zip entry must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
    }

    #[test]
    fn vzstd_rejects_short_corrupt_and_bad_crc_inputs() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..20_000u32)
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let expected_len = content.len() as u32;
        let valid = vzstd_pack(&content);

        // Short payload (< 24 bytes).
        let mut short = vec![0u8; 22];
        short[..4].copy_from_slice(b"VSZa");
        let err = process_chunk(
            &encrypt_steam_style(&short, &key),
            &key,
            expected_len,
            adler,
            &sha,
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
            &sha,
            "vzstd-footer",
        )
        .expect_err("bad VZstd footer must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Corrupt VZstd footer CRC32.
        let mut bad_crc = valid.clone();
        let crc_pos = bad_crc.len() - 15;
        bad_crc[crc_pos] ^= 0x01;
        let err = process_chunk(
            &encrypt_steam_style(&bad_crc, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzstd-crc",
        )
        .expect_err("bad VZstd crc32 must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Bogus u32::MAX decompressed size must fail cleanly without OOM.
        let mut huge_size = valid.clone();
        let total = huge_size.len();
        huge_size[total - 11..total - 7].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&huge_size, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzstd-huge-size",
        )
        .expect_err("mismatched huge VZstd footer size must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Flip a byte in ciphertext.
        let mut flipped = encrypt_steam_style(&valid, &key);
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x55;
        let err = process_chunk(&flipped, &key, expected_len, adler, &sha, "vzstd-flipped")
            .expect_err("corrupt ciphertext must fail");
        assert!(matches!(
            err,
            Error::Chunk { .. } | Error::Checksum { .. } | Error::DecryptFailed { .. }
        ));
    }

    #[test]
    fn vzip_rejects_invalid_props_bad_crc_and_truncation() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..4096u32)
            .map(|i| ((i.wrapping_mul(53) ^ (i >> 1)) & 0xFF) as u8)
            .collect();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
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
                &sha,
                "vzip-bad-props",
            )
            .expect_err("invalid LZMA properties byte must fail");
            assert!(matches!(err, Error::Chunk { .. }));
        }

        // Corrupt VZip footer CRC32.
        let mut bad_crc = valid.clone();
        let crc_pos = bad_crc.len() - 10;
        bad_crc[crc_pos] ^= 0x01;
        let err = process_chunk(
            &encrypt_steam_style(&bad_crc, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-crc",
        )
        .expect_err("bad VZip crc32 must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // Small dict_size raised to 4096.
        let small_content: Vec<u8> = (0..512u32).map(|i| ((i * 13) % 251) as u8).collect();
        let small_valid = vzip_pack(&small_content);
        for small_dict in [0u32, 1024u32] {
            let mut tweaked = small_valid.clone();
            tweaked[8..12].copy_from_slice(&small_dict.to_le_bytes());
            let out = process_chunk(
                &encrypt_steam_style(&tweaked, &key),
                &key,
                small_content.len() as u32,
                util::adler32_seed0(&small_content),
                &util::sha1(&small_content),
                "vzip-small-dict",
            )
            .expect("small dict_size raised to 4096");
            assert_eq!(out, small_content);
        }

        // Truncated LZMA stream.
        let payload_len = valid.len() - 12 - 10;
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&valid[..12 + (payload_len / 2)]);
        truncated.extend_from_slice(&valid[valid.len() - 10..]);
        let err = process_chunk(
            &encrypt_steam_style(&truncated, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-trunc",
        )
        .expect_err("truncated VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }));
    }

    #[test]
    fn short_decrypted_payload_rejected_cleanly() {
        let key = [0x42; 32];
        let sha = [0u8; 20];
        for short_plain in [b"short10byt".as_slice(), b"ab".as_slice()] {
            let packed = encrypt_steam_style(short_plain, &key);
            let err = process_chunk(&packed, &key, 100, 0, &sha, "short-plain")
                .expect_err("short decrypted payload must fail");
            assert!(matches!(err, Error::DecryptFailed { .. }));
        }
    }

    #[test]
    fn scratch_pool_reuses_buffers_trims_outliers_and_bounds_concurrency() {
        let pool = std::sync::Arc::new(ScratchPool::new());
        assert_eq!(pool.len(), 0);

        let key = [0x42; 32];
        let cipher = aes::Aes256Dec::new_from_slice(&key).expect("key");
        let wrong_cipher = aes::Aes256Dec::new_from_slice(&[0x11; 32]).expect("key");
        let content: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
        let content_len = content.len();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let packed = std::sync::Arc::new(pack_chunk(&content, &key, PackMode::Zstd));
        let file = std::sync::Arc::new(tempfile::tempfile().expect("temp file"));
        let dummy_path = Path::new("test.bin");

        for _ in 0..4 {
            process_chunk_at(
                &pool,
                &packed,
                &cipher,
                content_len as u32,
                adler,
                &sha,
                "reuse-ok",
                &file,
                dummy_path,
                &[0],
            )
            .expect("ok");
            assert_eq!(pool.len(), 1);
        }

        let err = process_chunk_at(
            &pool,
            &packed,
            &wrong_cipher,
            content_len as u32,
            adler,
            &sha,
            "reuse-err",
            &file,
            dummy_path,
            &[0],
        )
        .expect_err("wrong key must fail");
        assert_eq!(err.kind, ChunkFailureKind::Decrypt);
        assert!(matches!(err.error, Error::DecryptFailed { .. }));
        assert_eq!(pool.len(), 1);

        // Outlier trimming on check-in.
        let mut big = ChunkScratch::new();
        big.out = Vec::with_capacity(MAX_RETAINED_SCRATCH + 1024);
        pool.checkin(big);
        let checked = pool.checkout();
        assert_eq!(checked.out.capacity(), 0);
        pool.checkin(checked);

        // Concurrency bound.
        let pool2 = std::sync::Arc::new(ScratchPool::new());
        let cipher_arc = std::sync::Arc::new(cipher);
        const WORKERS: usize = 4;
        let handles: Vec<_> = (0..WORKERS)
            .map(|worker| {
                let pool = std::sync::Arc::clone(&pool2);
                let packed = std::sync::Arc::clone(&packed);
                let file = std::sync::Arc::clone(&file);
                let cipher = std::sync::Arc::clone(&cipher_arc);
                std::thread::spawn(move || {
                    let offset = (worker * content_len) as u64;
                    for _ in 0..8 {
                        process_chunk_at(
                            &pool,
                            &packed,
                            &cipher,
                            content_len as u32,
                            adler,
                            &sha,
                            "concurrent",
                            &file,
                            dummy_path,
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
        assert!(pool2.len() >= 1 && pool2.len() <= WORKERS);
    }
}
