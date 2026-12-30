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
/// Standard Steam uncompressed chunk size (1 MiB).
const STANDARD_CHUNK_CAP: usize = 1024 * 1024;
/// Ceiling for framed/encrypted 1 MiB chunks including incompressible LZMA1 (VZip) expansion
/// (~1.5-2% overhead), container headers/footers, and AES-CBC PKCS7 padding. Rounding up here
/// prevents repeated exact-size `realloc`s on high-entropy VZip depots while keeping standard
/// `<= 1 MiB` `out` buffers at exact 1 MiB.
const STANDARD_FRAMED_CAP: usize = STANDARD_CHUNK_CAP + 64 * 1024;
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
    /// Decompressed chunk content buffer (grown monotonically so `VZip`, `VZstd`, and `Zip`
    /// decode straight into `&mut out[..target]` without re-zeroing on every chunk).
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

/// Compute the rounded scratch allocation capacity for `needed` bytes:
/// - `<= 1 MiB`: coarse 256 KiB steps up to exact 1 MiB (keeps `out` tight on standard chunks);
/// - `1 MiB..=1088 KiB`: single 1088 KiB ceiling covering incompressible VZip/VZstd/Zip chunks
///   + framing + PKCS7 padding without repeated exact-size `realloc`s;
/// - `1088 KiB..=4 MiB`: coarse 256 KiB steps up to `MAX_RETAINED_SCRATCH`;
/// - `> 4 MiB`: exact `needed` (trimmed back to empty on check-in anyway).
fn scratch_target_cap(needed: usize) -> usize {
    if needed <= STANDARD_CHUNK_CAP {
        needed.next_multiple_of(SCRATCH_GROW_STEP)
    } else if needed <= STANDARD_FRAMED_CAP {
        STANDARD_FRAMED_CAP
    } else if needed <= MAX_RETAINED_SCRATCH {
        needed
            .next_multiple_of(SCRATCH_GROW_STEP)
            .min(MAX_RETAINED_SCRATCH)
    } else {
        needed
    }
}

/// Ensure `buf` has at least `needed` initialized bytes without ever shrinking `buf.len()`,
/// avoiding per-chunk `memset(0)` churn across repeated chunks.
///
/// When capacity must grow, allocates a fresh buffer instead of calling `realloc` on a populated
/// `Vec` so stale bytes from the previous chunk are not `memcpy`'d.
fn prepare_chunk_buf(buf: &mut Vec<u8>, needed: usize) {
    if buf.capacity() < needed {
        let target = scratch_target_cap(needed);
        if target == needed {
            *buf = vec![0; needed];
            return;
        }
        *buf = Vec::with_capacity(target);
    }
    if buf.len() < needed {
        buf.resize(needed, 0);
    }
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
    let out_len = process_into(
        &mut scratch,
        raw,
        &cipher,
        expected_len,
        expected_adler32,
        expected_sha1,
        chunk_id_hex,
    )
    .map_err(|failure| failure.error)?;
    scratch.out.truncate(out_len);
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
    let out_len = process_into(
        scratch,
        raw,
        cipher,
        expected_len,
        expected_adler32,
        expected_sha1,
        chunk_id_hex,
    )?;
    let out = &scratch.out[..out_len];
    for &offset in offsets {
        crate::fileio::write_at(file, out, offset).map_err(|e| ChunkFailure {
            kind: ChunkFailureKind::Local,
            error: Error::io_path(file_path)(e),
        })?;
    }
    Ok(())
}

/// The shared body of [`process_chunk`] and [`process_chunk_at`]: decrypt, decompress and
/// verify, returning the decompressed byte count stored in `&scratch.out[..out_len]`.
fn process_into(
    scratch: &mut ChunkScratch,
    raw: &[u8],
    cipher: &aes::Aes256Dec,
    expected_len: u32,
    expected_adler32: u32,
    expected_sha1: &[u8; 20],
    chunk_id_hex: &str,
) -> std::result::Result<usize, ChunkFailure> {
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
    prepare_chunk_buf(&mut scratch.plain, body.len());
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

    let out_len = if magic_vzstd {
        let _ = scratch.zstd_dctx()?;
        let plain = &scratch.plain[..decrypted_len];
        let out = &mut scratch.out;
        let dctx = scratch.dctx.as_mut().expect("dctx initialized");
        decompress_vzstd(plain, expected_len, out, dctx, &chunk_err)?
    } else if magic_vzip {
        decompress_vzip(decrypted, expected_len, &mut scratch.out, &chunk_err)?
    } else if magic_zip {
        decompress_zip(decrypted, expected_len, &mut scratch.out, &chunk_err)?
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
    };

    // 3. Verify against manifest expectations: exact length, seed-0 Adler-32, and SHA-1.
    if out_len != expected_len as usize {
        return Err(chunk_err(format!(
            "decompressed to {out_len} bytes, expected {expected_len}"
        ))
        .into());
    }
    let out = &scratch.out[..out_len];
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
    Ok(out_len)
}

fn decompress_vzstd(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    dctx: &mut zstd::bulk::Decompressor<'_>,
    err: &dyn Fn(String) -> Error,
) -> Result<usize> {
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

    prepare_chunk_buf(out, target);
    let written = dctx
        .decompress_to_buffer(frame, &mut out[..target])
        .map_err(|e| err(format!("zstd decompress failed: {e}")))?;
    if written != target {
        return Err(err(format!(
            "zstd produced {written} bytes, footer says {size_decompressed}"
        )));
    }
    let actual_crc = crc32fast::hash(&out[..target]);
    if actual_crc != crc_footer {
        return Err(err(format!(
            "VZstd CRC32 mismatch: expected {crc_footer:08x}, computed {actual_crc:08x}"
        )));
    }
    Ok(target)
}

fn decompress_vzip(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    err: &dyn Fn(String) -> Error,
) -> Result<usize> {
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
    let pb = u32::from(props_byte / 45);
    let rem = props_byte % 45;
    let lp = u32::from(rem / 9);
    let lc = u32::from(rem % 9);
    if lc + lp > 4 {
        return Err(err(format!(
            "unsupported LZMA properties byte {props_byte} (lc={lc}, lp={lp}, pb={pb}; lc + lp > 4)"
        )));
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

    let raw_opts = xz_native::RawOptions::default()
        .method(xz_native::RawMethod::lzma1_ext(
            Some(u64::from(size_decompressed)),
            true,
        ))
        .lzma(
            xz_native::LzmaOptions::default()
                .dict_size(dict_size)
                .lc(lc)
                .lp(lp)
                .pb(pb),
        );
    let mut decoder = xz_native::RawDecoder::with_options(&raw_opts)
        .map_err(|e| err(format!("lzma init failed: {e}")))?;

    let target = size_decompressed as usize;
    prepare_chunk_buf(out, target);

    // Decode directly from `lzma_payload` into the pre-sized monotonic scratch slice without
    // per-chunk input buffering or output re-zeroing. Once `out_pos == target`, keep driving the
    // decoder with a 1-byte probe slice until `StreamEnd` so deferred errors, optional end-of-
    // payload markers, truncated 0-byte streams, and oversized payloads are all strictly checked.
    let mut in_pos = 0;
    let mut out_pos = 0;
    let mut extra = [0u8; 1];
    loop {
        let dst = if out_pos < target {
            &mut out[out_pos..target]
        } else {
            &mut extra[..]
        };
        let (consumed, written, status) = decoder
            .decode(&lzma_payload[in_pos..], dst, true)
            .map_err(|e| err(format!("lzma decompress failed: {e}")))?;
        in_pos += consumed;
        if out_pos < target {
            out_pos += written;
        } else if written > 0 {
            return Err(err(format!(
                "lzma produced more than {size_decompressed} bytes"
            )));
        }
        if status == xz_native::Status::StreamEnd {
            break;
        }
        if consumed == 0 && written == 0 {
            return Err(err("lzma stream stalled before completion".to_owned()));
        }
    }
    if out_pos != target {
        return Err(err(format!(
            "lzma produced {out_pos} bytes, footer says {size_decompressed}"
        )));
    }
    let actual_crc = crc32fast::hash(&out[..target]);
    if actual_crc != crc_footer {
        return Err(err(format!(
            "VZip CRC32 mismatch: expected {crc_footer:08x}, computed {actual_crc:08x}"
        )));
    }
    Ok(target)
}

fn decompress_zip(
    data: &[u8],
    expected_len: u32,
    out: &mut Vec<u8>,
    err: &dyn Fn(String) -> Error,
) -> Result<usize> {
    let mut archive = zip::ZipArchive::new(Cursor::new(data))
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if archive.len() != 1 {
        return Err(err(format!(
            "zip chunk contains {} entries, expected 1",
            archive.len()
        )));
    }
    let mut entry = archive
        .by_index(0)
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if entry.size() != u64::from(expected_len) {
        return Err(err(format!(
            "zip entry declares {} bytes, expected {expected_len}",
            entry.size()
        )));
    }
    let target = expected_len as usize;
    prepare_chunk_buf(out, target);
    entry
        .read_exact(&mut out[..target])
        .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    // Reading past `target` both rejects zip bombs whose deflate stream exceeds the header's
    // declared size and forces `ZipFile`'s CRC32 reader to observe EOF and validate the checksum.
    let mut extra = [0u8; 1];
    let trailing = loop {
        match entry.read(&mut extra) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            res => break res,
        }
    }
    .map_err(|e| err(format!("zip container corrupt: {e}")))?;
    if trailing != 0 {
        return Err(err(format!(
            "zip decompressed to more than {expected_len} bytes"
        )));
    }
    Ok(target)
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

    fn vzip_pack_with_eopm(content: &[u8], end_marker: bool) -> Vec<u8> {
        let mut opts =
            xz_native::RawOptions::preset(xz_native::RawMethod::lzma1_ext(None, end_marker), 6)
                .expect("lzma preset");
        opts.lzma.dict_size = (1 << 20).min(content.len().max(4096) as u32);
        let raw_lzma = xz_native::compress_raw(content, &opts).expect("lzma encode");
        let props_byte = ((opts.lzma.pb * 5 + opts.lzma.lp) * 9 + opts.lzma.lc) as u8;
        let dict_size = opts.lzma.dict_size.to_le_bytes();

        let mut out = Vec::new();
        out.extend_from_slice(b"VZ");
        out.push(b'a');
        out.extend_from_slice(&crc32(content).to_le_bytes());
        out.push(props_byte);
        out.extend_from_slice(&dict_size);
        out.extend_from_slice(&raw_lzma);
        out.extend_from_slice(&crc32(content).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&VZIP_FOOTER_LE.to_le_bytes());
        out
    }

    fn vzip_pack(content: &[u8]) -> Vec<u8> {
        vzip_pack_with_eopm(content, false)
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

    #[test]
    fn vzip_accepts_stream_with_and_without_end_marker() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..12_345u32)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 3)) & 0xFF) as u8)
            .collect();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let hex = util::to_hex_lower(&sha);

        for end_marker in [false, true] {
            let vzip = vzip_pack_with_eopm(&content, end_marker);
            let packed = encrypt_steam_style(&vzip, &key);
            let out = process_chunk(&packed, &key, content.len() as u32, adler, &sha, &hex)
                .expect("vzip roundtrip");
            assert_eq!(out, content, "mismatch for end_marker={end_marker}");
        }
    }

    #[test]
    fn vzip_rejects_zip_bomb_unsupported_props_negative_size_and_bad_framing() {
        let key = [0x42; 32];

        // 1. Zip-bomb: 64 KiB payload forged with footer size = 64 bytes and matching 64-byte CRC.
        let bomb_raw = vzip_pack(&vec![0u8; 64 * 1024]);
        let forged_len = 64u32;
        let expected_64 = [0u8; 64];
        let forged_crc = crc32(&expected_64);
        let mut forged = bomb_raw.clone();
        let total = forged.len();
        forged[3..7].copy_from_slice(&forged_crc.to_le_bytes());
        forged[total - 10..total - 6].copy_from_slice(&forged_crc.to_le_bytes());
        forged[total - 6..total - 2].copy_from_slice(&(forged_len as i32).to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&forged, &key),
            &key,
            forged_len,
            util::adler32_seed0(&expected_64),
            &util::sha1(&expected_64),
            "vzip-bomb",
        )
        .expect_err("forged oversized VZip payload must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 2. Unsupported lc + lp > 4 props (liblzma limit): e.g. lc=5,lp=0,pb=0 (5) and lc=4,lp=1 (13).
        let content: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let valid = vzip_pack(&content);
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let expected_len = content.len() as u32;
        for unsupported_props in [5u8, 13u8, 224u8] {
            let mut bad = valid.clone();
            bad[7] = unsupported_props;
            let err = process_chunk(
                &encrypt_steam_style(&bad, &key),
                &key,
                expected_len,
                adler,
                &sha,
                "vzip-lclp",
            )
            .expect_err("lc + lp > 4 must be rejected cleanly");
            assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
        }

        // 3. Negative footer size.
        let mut neg = valid.clone();
        let ntotal = neg.len();
        neg[ntotal - 6..ntotal - 2].copy_from_slice(&(-1i32).to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&neg, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-neg",
        )
        .expect_err("negative VZip size must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // 4. Bad footer magic.
        let mut bad_footer = valid.clone();
        let last = bad_footer.len() - 1;
        bad_footer[last] ^= 0xFF;
        let err = process_chunk(
            &encrypt_steam_style(&bad_footer, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-footer",
        )
        .expect_err("bad VZip footer must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // 5. Short VZip payload (< 23 bytes).
        let mut short = vec![0u8; 20];
        short[..3].copy_from_slice(b"VZa");
        let err = process_chunk(
            &encrypt_steam_style(&short, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-short",
        )
        .expect_err("short VZip payload must fail");
        assert!(matches!(err, Error::Chunk { .. }));

        // 6. Huge bogus dict_size (u32::MAX) is clamped to expected_len without OOM.
        let mut huge_dict = valid.clone();
        huge_dict[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let out = process_chunk(
            &encrypt_steam_style(&huge_dict, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-huge-dict",
        )
        .expect("huge dict_size must be clamped safely");
        assert_eq!(out, content);

        // 7. Corrupt byte mid-stream in LZMA payload (tests deferred error handling).
        let mut corrupt_mid = valid.clone();
        let mid = 12 + (valid.len() - 22) / 2;
        corrupt_mid[mid] ^= 0xA5;
        let err = process_chunk(
            &encrypt_steam_style(&corrupt_mid, &key),
            &key,
            expected_len,
            adler,
            &sha,
            "vzip-corrupt-mid",
        )
        .expect_err("mid-stream corrupt VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }));
    }

    #[test]
    fn empty_zero_byte_chunks_roundtrip_and_reject_truncation() {
        let key = [0x42; 32];
        let content: &[u8] = b"";
        let adler = util::adler32_seed0(content);
        let sha = util::sha1(content);
        let hex = util::to_hex_lower(&sha);

        for container in [
            vzstd_pack(content),
            vzip_pack_with_eopm(content, false),
            vzip_pack_with_eopm(content, true),
            zip_pack(content),
        ] {
            let packed = encrypt_steam_style(&container, &key);
            let out =
                process_chunk(&packed, &key, 0, adler, &sha, &hex).expect("0-byte chunk roundtrip");
            assert!(out.is_empty());
        }

        // Truncated 0-byte VZip (only 2 bytes of LZMA payload, < 5 range-coder init bytes).
        let mut trunc = Vec::new();
        trunc.extend_from_slice(b"VZa");
        trunc.extend_from_slice(&crc32(content).to_le_bytes());
        trunc.push(0x5D);
        trunc.extend_from_slice(&4096u32.to_le_bytes());
        trunc.extend_from_slice(&[0u8, 0u8]);
        trunc.extend_from_slice(&crc32(content).to_le_bytes());
        trunc.extend_from_slice(&0i32.to_le_bytes());
        trunc.extend_from_slice(&VZIP_FOOTER_LE.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&trunc, &key),
            &key,
            0,
            adler,
            &sha,
            "vzip-empty-trunc",
        )
        .expect_err("truncated 0-byte VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
    }

    #[test]
    fn zip_rejects_corrupt_crc_and_forged_size_stream() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..8192u32).map(|i| ((i * 29) & 0xFF) as u8).collect();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let valid = zip_pack(&content);

        // Corrupt the stored CRC32 in both local file header (offset 14) and central directory
        // so `read_exact` reads all bytes and only the trailing EOF probe triggers CRC failure.
        let mut bad_crc = valid.clone();
        let crc_bytes = crc32(&content).to_le_bytes();
        let mut flipped = 0usize;
        for i in 0..=bad_crc.len().saturating_sub(4) {
            if bad_crc[i..i + 4] == crc_bytes {
                bad_crc[i] ^= 0xFF;
                flipped += 1;
            }
        }
        assert!(flipped >= 2, "expected local + central directory CRC32");
        let err = process_chunk(
            &encrypt_steam_style(&bad_crc, &key),
            &key,
            content.len() as u32,
            adler,
            &sha,
            "zip-bad-crc",
        )
        .expect_err("corrupt zip CRC32 must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // Forged header declaring 64 bytes when the deflate payload actually expands to 8192.
        let mut forged = valid.clone();
        let orig_size = (content.len() as u32).to_le_bytes();
        let fake_size = 64u32.to_le_bytes();
        let mut patched = 0usize;
        for i in 0..=forged.len().saturating_sub(4) {
            if forged[i..i + 4] == orig_size {
                forged[i..i + 4].copy_from_slice(&fake_size);
                patched += 1;
            }
        }
        assert!(patched >= 2, "expected local + central uncompressed size");
        let first64 = &content[..64];
        let err = process_chunk(
            &encrypt_steam_style(&forged, &key),
            &key,
            64,
            util::adler32_seed0(first64),
            &util::sha1(first64),
            "zip-forged-size",
        )
        .expect_err("zip stream exceeding declared size must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
    }

    #[test]
    fn monotonic_scratch_handles_large_then_small_chunks_without_stale_bytes() {
        let pool = ScratchPool::new();
        let key = [0x42; 32];
        let cipher = aes::Aes256Dec::new_from_slice(&key).expect("key");
        let big = vec![0xAAu8; 64 * 1024];
        let small = vec![0x55u8; 123];

        for mode in [PackMode::Lzma, PackMode::Zstd, PackMode::Zip] {
            let big_packed = pack_chunk(&big, &key, mode);
            let small_packed = pack_chunk(&small, &key, mode);

            let f_big = tempfile::tempfile().expect("tmp");
            process_chunk_at(
                &pool,
                &big_packed,
                &cipher,
                big.len() as u32,
                util::adler32_seed0(&big),
                &util::sha1(&big),
                "big",
                &f_big,
                Path::new("big.bin"),
                &[0],
            )
            .expect("big ok");

            let mut f_small = tempfile::tempfile().expect("tmp");
            process_chunk_at(
                &pool,
                &small_packed,
                &cipher,
                small.len() as u32,
                util::adler32_seed0(&small),
                &util::sha1(&small),
                "small",
                &f_small,
                Path::new("small.bin"),
                &[0],
            )
            .expect("small ok");

            use std::io::Seek;
            f_small.seek(std::io::SeekFrom::Start(0)).unwrap();
            let mut written = Vec::new();
            f_small.read_to_end(&mut written).unwrap();
            assert_eq!(written, small);
        }
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn vzip_handles_wrapping_dict_8mib_header_early_eopm_and_one_byte_truncation() {
        let key = [0x42; 32];
        let content: Vec<u8> = (0..32_768u32)
            .map(|i| ((i.wrapping_mul(41) ^ (i >> 2)) & 0xFF) as u8)
            .collect();
        let adler = util::adler32_seed0(&content);
        let sha = util::sha1(&content);
        let hex = util::to_hex_lower(&sha);

        // 1. Dictionary smaller than output (4 KiB dict for 32 KiB chunk) exercises ring wrapping.
        let mut wrap_opts =
            xz_native::RawOptions::preset(xz_native::RawMethod::lzma1_ext(None, false), 6)
                .expect("preset");
        wrap_opts.lzma.dict_size = 4096;
        let wrap_raw = xz_native::compress_raw(&content, &wrap_opts).expect("compress");
        let mut wrap_vzip = Vec::new();
        wrap_vzip.extend_from_slice(b"VZa");
        wrap_vzip.extend_from_slice(&crc32(&content).to_le_bytes());
        wrap_vzip.push(0x5D);
        wrap_vzip.extend_from_slice(&4096u32.to_le_bytes());
        wrap_vzip.extend_from_slice(&wrap_raw);
        wrap_vzip.extend_from_slice(&crc32(&content).to_le_bytes());
        wrap_vzip.extend_from_slice(&(content.len() as u32).to_le_bytes());
        wrap_vzip.extend_from_slice(&VZIP_FOOTER_LE.to_le_bytes());
        let out = process_chunk(
            &encrypt_steam_style(&wrap_vzip, &key),
            &key,
            content.len() as u32,
            adler,
            &sha,
            &hex,
        )
        .expect("small-dict wrapping VZip must decode cleanly");
        assert_eq!(out, content);

        // 2. SteamKit2-style 8 MiB dict header clamped safely to expected_len.
        let mut dict_8m = vzip_pack(&content);
        dict_8m[8..12].copy_from_slice(&(8u32 << 20).to_le_bytes());
        let out = process_chunk(
            &encrypt_steam_style(&dict_8m, &key),
            &key,
            content.len() as u32,
            adler,
            &sha,
            &hex,
        )
        .expect("8 MiB dict header must clamp cleanly");
        assert_eq!(out, content);

        // 3. Truncated by just 1 byte at the end of the LZMA payload (missing final RC flush byte).
        let valid = vzip_pack(&content);
        let mut trunc_1 = Vec::new();
        trunc_1.extend_from_slice(&valid[..valid.len() - 11]);
        trunc_1.extend_from_slice(&valid[valid.len() - 10..]);
        let err = process_chunk(
            &encrypt_steam_style(&trunc_1, &key),
            &key,
            content.len() as u32,
            adler,
            &sha,
            "vzip-trunc-1",
        )
        .expect_err("1-byte truncated VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 4. Early EOPM (stream terminates at 100 bytes while footer/manifest declare 200 bytes).
        let short = &content[..100];
        let mut early = vzip_pack_with_eopm(short, true);
        let etotal = early.len();
        early[etotal - 6..etotal - 2].copy_from_slice(&200i32.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&early, &key),
            &key,
            200,
            util::adler32_seed0(&content[..200]),
            &util::sha1(&content[..200]),
            "vzip-early-eopm",
        )
        .expect_err("early EOPM VZip must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 5. Explicit diagnostic error message for lc + lp > 4.
        let mut bad_lclp = valid;
        bad_lclp[7] = 13; // lc=4, lp=1, pb=0
        let err = process_chunk(
            &encrypt_steam_style(&bad_lclp, &key),
            &key,
            content.len() as u32,
            adler,
            &sha,
            "vzip-lclp-msg",
        )
        .expect_err("lc + lp > 4 must fail");
        assert!(
            matches!(err, Error::Chunk { ref reason, .. } if reason.contains("lc + lp > 4")),
            "was: {err}"
        );
    }

    #[test]
    fn vzstd_rejects_zip_bomb_short_frame_forged_empty_and_recovers_pooled_dctx() {
        let key = [0x42; 32];

        // 1. VZstd zip-bomb: 64 KiB frame forged with footer size = 64 bytes and matching CRC.
        let bomb = vec![0u8; 64 * 1024];
        let mut forged = vzstd_pack(&bomb);
        let expected_64 = [0u8; 64];
        let crc64 = crc32(&expected_64);
        let total = forged.len();
        forged[4..8].copy_from_slice(&crc64.to_le_bytes());
        forged[total - 15..total - 11].copy_from_slice(&crc64.to_le_bytes());
        forged[total - 11..total - 7].copy_from_slice(&64u32.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&forged, &key),
            &key,
            64,
            util::adler32_seed0(&expected_64),
            &util::sha1(&expected_64),
            "vzstd-bomb",
        )
        .expect_err("oversized VZstd frame must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 2. Short frame: frame expands to 100 bytes while footer/manifest declare 200 bytes.
        let short_data = vec![0x33u8; 100];
        let mut short_frame = vzstd_pack(&short_data);
        let stotal = short_frame.len();
        short_frame[stotal - 11..stotal - 7].copy_from_slice(&200u32.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&short_frame, &key),
            &key,
            200,
            0,
            &[0u8; 20],
            "vzstd-short-frame",
        )
        .expect_err("short VZstd frame must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 3. Forged 0-byte chunk whose zstd frame actually expands to non-empty bytes.
        let mut forged_zero = vzstd_pack(b"not empty");
        let ztotal = forged_zero.len();
        forged_zero[ztotal - 15..ztotal - 11].copy_from_slice(&crc32(b"").to_le_bytes());
        forged_zero[ztotal - 11..ztotal - 7].copy_from_slice(&0u32.to_le_bytes());
        let err = process_chunk(
            &encrypt_steam_style(&forged_zero, &key),
            &key,
            0,
            util::adler32_seed0(b""),
            &util::sha1(b""),
            "vzstd-forged-zero",
        )
        .expect_err("non-empty VZstd frame claiming 0 bytes must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");

        // 4. Pooled DCtx recovers cleanly after failing on a corrupt frame.
        let pool = ScratchPool::new();
        let cipher = aes::Aes256Dec::new_from_slice(&key).expect("key");
        let good = b"valid zstd chunk after corrupt frame".repeat(200);
        let mut corrupt = vzstd_pack(&good);
        let mid = 8 + (corrupt.len() - 23) / 2;
        corrupt[mid] ^= 0xFF;
        let file = tempfile::tempfile().expect("tmp");
        let err = process_chunk_at(
            &pool,
            &encrypt_steam_style(&corrupt, &key),
            &cipher,
            good.len() as u32,
            util::adler32_seed0(&good),
            &util::sha1(&good),
            "vzstd-corrupt",
            &file,
            Path::new("corrupt.bin"),
            &[0],
        )
        .expect_err("corrupt VZstd frame must fail");
        assert_eq!(err.kind, ChunkFailureKind::Corrupt);

        process_chunk_at(
            &pool,
            &pack_chunk(&good, &key, PackMode::Zstd),
            &cipher,
            good.len() as u32,
            util::adler32_seed0(&good),
            &util::sha1(&good),
            "vzstd-good",
            &file,
            Path::new("good.bin"),
            &[0],
        )
        .expect("pooled DCtx must decode cleanly after error");
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn zip_stored_roundtrip_and_zero_byte_bad_crc_are_validated() {
        use std::io::Write;
        let key = [0x42; 32];
        let content: Vec<u8> = (0..4096u32).map(|i| ((i * 19) & 0xFF) as u8).collect();

        // Stored (uncompressed) zip entry roundtrip.
        let mut stored = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut stored));
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            writer.start_file("chunk", opts).expect("entry");
            writer.write_all(&content).expect("write");
            writer.finish().expect("finish");
        }
        let out = process_chunk(
            &encrypt_steam_style(&stored, &key),
            &key,
            content.len() as u32,
            util::adler32_seed0(&content),
            &util::sha1(&content),
            "zip-stored",
        )
        .expect("stored zip must roundtrip");
        assert_eq!(out, content);

        // 0-byte zip entry with forged CRC32 must still fail via trailing EOF probe.
        let mut empty_zip = zip_pack(b"");
        // Local header CRC32 sits at offset 14; central directory CRC32 sits at EOCD-relative entry+16.
        empty_zip[14..18].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        for i in 0..=empty_zip.len().saturating_sub(20) {
            if &empty_zip[i..i + 4] == b"PK\x01\x02" {
                empty_zip[i + 16..i + 20].copy_from_slice(&0x1234_5678u32.to_le_bytes());
            }
        }
        let err = process_chunk(
            &encrypt_steam_style(&empty_zip, &key),
            &key,
            0,
            util::adler32_seed0(b""),
            &util::sha1(b""),
            "zip-empty-bad-crc",
        )
        .expect_err("0-byte zip with bad CRC32 must fail");
        assert!(matches!(err, Error::Chunk { .. }), "was: {err}");
    }

    #[test]
    fn prepare_chunk_buf_avoids_repeated_realloc_on_incompressible_vzip_sizes() {
        let mut out = Vec::new();
        prepare_chunk_buf(&mut out, STANDARD_CHUNK_CAP);
        assert_eq!(out.len(), STANDARD_CHUNK_CAP);
        assert_eq!(out.capacity(), STANDARD_CHUNK_CAP);

        // High-entropy 1 MiB VZip chunks expand ~1.4-2% (1,055 KiB -> 1,068 KiB).
        // Rounding to STANDARD_FRAMED_CAP (1,088 KiB) guarantees one allocation with no churn.
        let mut plain = Vec::new();
        prepare_chunk_buf(&mut plain, 1_055_000);
        let first_ptr = plain.as_ptr();
        let first_cap = plain.capacity();
        assert_eq!(first_cap, STANDARD_FRAMED_CAP);

        for size in [1_058_000, 1_063_200, 1_070_000, 500_000, 1_064_000] {
            prepare_chunk_buf(&mut plain, size);
            assert_eq!(plain.as_ptr(), first_ptr, "unexpected realloc at {size}");
            assert_eq!(plain.capacity(), first_cap);
            assert!(plain.len() >= size);
        }
    }
}
