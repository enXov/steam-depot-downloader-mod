//! Steam depot manifest (the binary format fed by `-manifestfile`).
//!
//! The bytes are a little-endian sequence of `[u32 magic][u32 length][protobuf payload]`
//! sections ending with an EOF magic.
//!
//! Manifests frequently ship with AES-encrypted file names - call
//! [`DepotManifest::decrypt_filenames`] with the depot key to read the real paths.

mod names;
pub(crate) mod parse;

use std::path::Path;

use crate::error::{Error, Result};
use crate::util;

/// Maximum uncompressed size allowed for a single manifest chunk (32 MiB).
///
/// SteamPipe chunks are ~1 MiB uncompressed; capping at 32 MiB leaves wide headroom for any
/// unusual manifest while blocking crafted multi-gigabyte OOM allocations.
pub(crate) const MAX_CHUNK_UNCOMPRESSED: u32 = 32 * 1024 * 1024;

/// File flag bits used in `ContentManifestPayload.FileMapping.flags` (SteamKit `EDepotFileFlag`).
pub mod flags {
    /// User-editable configuration file.
    pub const USER_CONFIG: u32 = 1;
    /// Versioned user configuration file.
    pub const VERSIONED_USER_CONFIG: u32 = 2;
    /// File content is encrypted.
    pub const ENCRYPTED: u32 = 4;
    /// File should be marked read-only.
    pub const READ_ONLY: u32 = 8;
    /// Hidden file attribute.
    pub const HIDDEN: u32 = 16;
    /// File is executable (`+x` on Unix).
    pub const EXECUTABLE: u32 = 32;
    /// Entry represents a directory, not a content file.
    pub const DIRECTORY: u32 = 64;
    /// Custom executable (`+x` on Unix).
    pub const CUSTOM_EXECUTABLE: u32 = 128;
    /// Install script executed by the Steam client.
    pub const INSTALL_SCRIPT: u32 = 256;
    /// Entry represents a symbolic link (`ManifestFile::link_target` holds the target).
    pub const SYMLINK: u32 = 512;
}

/// One chunk of a file: where its (uncompressed) bytes live in the file plus the checksums
/// used to verify them (`adler32` is Steam's seed-0 Adler-32 over the uncompressed bytes).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestChunk {
    /// Chunk id - SHA-1 of the *uncompressed* chunk content, also used as the CDN object name.
    pub id: [u8; 20],
    /// Seed-0 Adler-32 of the *uncompressed* content.
    pub adler32: u32,
    /// Byte offset of this chunk inside the final file.
    pub offset: u64,
    pub len_uncompressed: u32,
    pub len_compressed: u32,
}

/// One file entry of a manifest (`path` is always `/`-normalized, forward slashes).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    pub path: String,
    pub size: u64,
    /// See [`flags`].
    pub flags: u32,
    /// SHA-1 of the whole file content, if present in the manifest.
    pub sha_content: Option<[u8; 20]>,
    /// Symlink target, if this is a symlink entry.
    pub link_target: Option<String>,
    /// The file's chunks, sorted by ascending [`ManifestChunk::offset`].
    pub chunks: Vec<ManifestChunk>,
}

impl ManifestFile {
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.flags & flags::DIRECTORY != 0
    }

    #[must_use]
    pub fn is_symlink(&self) -> bool {
        self.flags & flags::SYMLINK != 0
    }

    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.flags & flags::EXECUTABLE != 0 || self.flags & flags::CUSTOM_EXECUTABLE != 0
    }
}

impl ManifestChunk {
    /// The chunk id as lowercase hex - this is the CDN object name of the chunk.
    #[must_use]
    pub fn id_hex(&self) -> String {
        crate::util::to_hex_lower(&self.id)
    }
}

/// A parsed depot manifest.
///
/// # Errors during parsing
///
/// `depot_id` and `manifest_gid` are required to be present in the manifest metadata - this is
/// what makes explicit `-depot`/`-manifest` arguments unnecessary.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepotManifest {
    depot_id: u32,
    manifest_gid: u64,
    creation_unix: u32,
    filenames_encrypted: bool,
    total_size_uncompressed: u64,
    total_size_compressed: u64,
    files: Vec<ManifestFile>,
}

impl DepotManifest {
    /// Parse raw manifest bytes (the exact content of a `.manifest` file).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Manifest`] if the binary framing, protobuf sections, required metadata,
    /// or chunk bounds/check invariants are invalid.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = parse::parse(bytes)?;
        Self::from_sections(raw)
    }

    /// Load and parse a manifest from a file on disk using blocking I/O (CLI equivalent:
    /// `-manifestfile <file>`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::IoWithPath`] if reading fails, or [`Error::Manifest`] if the file is
    /// empty or invalid.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let bytes = std::fs::read(path).map_err(Error::io_path(path))?;
        if bytes.is_empty() {
            return Err(Error::Manifest(format!("{} is empty", path.display())));
        }
        Self::from_bytes(&bytes)
    }

    /// Decrypt all file names in place using the depot's key, given as the 64-character hex
    /// string.
    ///
    /// No-op if `filenames_encrypted` is false. On failure, `self` is left completely unmodified.
    /// Afterwards `filenames_encrypted()` returns false and files are sorted case-insensitively
    /// (matching Steam).
    ///
    /// # Errors
    ///
    /// Fails with [`Error::ManifestNameDecrypt`] when the hex key is invalid or a name cannot
    /// be decrypted (wrong key / corrupt data).
    pub fn decrypt_filenames(&mut self, depot_key_hex: &str) -> Result<()> {
        if !self.filenames_encrypted {
            return Ok(());
        }
        let depot_key = util::parse_hex_key(depot_key_hex).ok_or_else(|| {
            Error::ManifestNameDecrypt(
                "invalid depot key: expected exactly 64 hex characters".to_owned(),
            )
        })?;
        self.decrypt_filenames_with(&depot_key)
    }

    /// Internal variant for already-parsed keys (the download engine holds `[u8; 32]`).
    pub(crate) fn decrypt_filenames_with(&mut self, depot_key: &[u8; 32]) -> Result<()> {
        if !self.filenames_encrypted {
            return Ok(());
        }
        names::decrypt_names(&mut self.files, depot_key)?;
        self.filenames_encrypted = false;
        // Steam sorts after decryption with OrdinalIgnoreCase; ASCII fast-path avoids O(N log N)
        // String allocations on large manifests.
        self.files
            .sort_unstable_by(|a, b| util::case_insensitive_cmp(&a.path, &b.path));
        Ok(())
    }

    #[must_use]
    pub fn depot_id(&self) -> u32 {
        self.depot_id
    }

    #[must_use]
    pub fn manifest_gid(&self) -> u64 {
        self.manifest_gid
    }

    #[must_use]
    pub fn creation_unix(&self) -> u32 {
        self.creation_unix
    }

    #[must_use]
    pub fn filenames_encrypted(&self) -> bool {
        self.filenames_encrypted
    }

    #[must_use]
    pub fn total_size_uncompressed(&self) -> u64 {
        self.total_size_uncompressed
    }

    #[must_use]
    pub fn total_size_compressed(&self) -> u64 {
        self.total_size_compressed
    }

    #[must_use]
    pub fn files(&self) -> &[ManifestFile] {
        &self.files
    }

    /// Consume into the file list.
    #[must_use]
    pub(crate) fn into_files(self) -> Vec<ManifestFile> {
        self.files
    }

    fn from_sections(raw: parse::RawSections) -> Result<Self> {
        let metadata = raw.metadata;
        let depot_id = metadata
            .depot_id
            .ok_or_else(|| Error::Manifest("metadata is missing depot_id".to_owned()))?;
        let manifest_gid = metadata
            .gid_manifest
            .ok_or_else(|| Error::Manifest("metadata is missing gid_manifest".to_owned()))?;
        let filenames_encrypted = metadata.filenames_encrypted.unwrap_or(false);

        let mut files = Vec::with_capacity(raw.payload.mappings.len());
        for mapping in raw.payload.mappings {
            let filename = mapping
                .filename
                .ok_or_else(|| Error::Manifest("file entry is missing a filename".to_owned()))?;
            let size = mapping.size.unwrap_or(0);
            let file_flags = mapping.flags.unwrap_or(0);
            let is_dir = file_flags & flags::DIRECTORY != 0;
            let is_symlink = file_flags & flags::SYMLINK != 0;

            let mut chunks = Vec::with_capacity(mapping.chunks.len());
            for chunk in mapping.chunks {
                let sha = chunk.sha.ok_or_else(|| {
                    Error::Manifest(format!("chunk of '{filename}' is missing sha"))
                })?;
                let id: [u8; 20] = sha.as_slice().try_into().map_err(|_| {
                    Error::Manifest(format!(
                        "chunk of '{filename}' has a {}-byte sha",
                        sha.len()
                    ))
                })?;
                let adler32 = chunk.crc.ok_or_else(|| {
                    Error::Manifest(format!("chunk of '{filename}' is missing crc checksum"))
                })?;
                let offset = chunk.offset.unwrap_or(0);
                let len_uncompressed = chunk.cb_original.unwrap_or(0);
                if len_uncompressed > MAX_CHUNK_UNCOMPRESSED {
                    return Err(Error::Manifest(format!(
                        "chunk of '{filename}' declares uncompressed size {len_uncompressed} exceeding limit {MAX_CHUNK_UNCOMPRESSED}"
                    )));
                }
                let end = offset
                    .checked_add(u64::from(len_uncompressed))
                    .ok_or_else(|| {
                        Error::Manifest(format!("chunk offset+size overflow in '{filename}'"))
                    })?;
                if !is_dir && !is_symlink && end > size {
                    return Err(Error::Manifest(format!(
                        "chunk in '{filename}' extends past declared file size ({end} > {size})"
                    )));
                }
                chunks.push(ManifestChunk {
                    id,
                    adler32,
                    offset,
                    len_uncompressed,
                    len_compressed: chunk.cb_compressed.unwrap_or(0),
                });
            }

            if !is_dir && !is_symlink {
                if size > 0 && chunks.is_empty() {
                    return Err(Error::Manifest(format!(
                        "file '{filename}' declares non-zero size {size} with no chunks"
                    )));
                }
                // Steam stores a file's chunks in an arbitrary order (usually by chunk id),
                // not by offset - e.g. 314 of the 346 multi-chunk files of the Aion 2 fixture
                // are out of order. Sort ascending for sequential I/O and check non-overlap.
                chunks.sort_unstable_by_key(|chunk| chunk.offset);
                for pair in chunks.windows(2) {
                    let prev_end = pair[0].offset + u64::from(pair[0].len_uncompressed);
                    if prev_end > pair[1].offset {
                        return Err(Error::Manifest(format!(
                            "file '{filename}' has overlapping chunks ({prev_end} > {})",
                            pair[1].offset
                        )));
                    }
                }
            }

            let sha_content = match mapping.sha_content {
                Some(bytes) => Some(bytes.as_slice().try_into().map_err(|_| {
                    Error::Manifest(format!(
                        "file '{filename}' has a {}-byte content hash",
                        bytes.len()
                    ))
                })?),
                None => None,
            };

            // Encrypted names are base64 and normalized during decryption; plaintext names
            // only allocate when `\` is actually present.
            let path = if !filenames_encrypted && filename.contains('\\') {
                filename.replace('\\', "/")
            } else {
                filename
            };

            let link_target =
                mapping
                    .linktarget
                    .filter(|target| !target.is_empty())
                    .map(|target| {
                        if !filenames_encrypted && target.contains('\\') {
                            target.replace('\\', "/")
                        } else {
                            target
                        }
                    });

            files.push(ManifestFile {
                path,
                size,
                flags: file_flags,
                sha_content,
                link_target,
                chunks,
            });
        }

        Ok(DepotManifest {
            depot_id,
            manifest_gid,
            creation_unix: metadata.creation_time.unwrap_or(0),
            filenames_encrypted,
            total_size_uncompressed: metadata.cb_disk_original.unwrap_or(0),
            total_size_compressed: metadata.cb_disk_compressed.unwrap_or(0),
            files,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use parse::tests::fixture_section_stream;

    #[test]
    fn parses_synthetic_manifest() {
        let bytes = fixture_section_stream(731, 7617, false);
        let manifest = DepotManifest::from_bytes(&bytes).expect("parse");
        assert_eq!(manifest.depot_id(), 731);
        assert_eq!(manifest.manifest_gid(), 7617);
        assert!(!manifest.filenames_encrypted());
        assert_eq!(manifest.files().len(), 2);
        assert_eq!(manifest.files()[0].path, "bin/game.exe");
        assert_eq!(manifest.files()[0].chunks[0].len_uncompressed, 3);
    }

    #[test]
    fn rejects_garbage() {
        assert!(DepotManifest::from_bytes(b"nonsense").is_err());
        assert!(DepotManifest::from_bytes(b"").is_err());
    }

    #[test]
    fn normalization_of_backslashes() {
        let bytes = fixture_section_stream(1, 1, false);
        let manifest = DepotManifest::from_bytes(&bytes).expect("parse");
        assert!(manifest.files().iter().all(|f| !f.path.contains('\\')));
    }

    #[test]
    fn rejects_invalid_chunk_shapes_and_missing_crc() {
        use prost::Message;
        use steam_protobuf_rs::content_manifest_payload::{FileMapping, file_mapping::ChunkData};
        use steam_protobuf_rs::{ContentManifestMetadata, ContentManifestPayload};

        let encode = |mappings: Vec<FileMapping>| -> Vec<u8> {
            let payload = ContentManifestPayload { mappings };
            let metadata = ContentManifestMetadata {
                depot_id: Some(1),
                gid_manifest: Some(1),
                ..Default::default()
            };
            let mut out = Vec::new();
            let pb = payload.encode_to_vec();
            out.extend_from_slice(&parse::PAYLOAD_MAGIC.to_le_bytes());
            out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
            out.extend_from_slice(&pb);
            let mb = metadata.encode_to_vec();
            out.extend_from_slice(&parse::METADATA_MAGIC.to_le_bytes());
            out.extend_from_slice(&(mb.len() as u32).to_le_bytes());
            out.extend_from_slice(&mb);
            out.extend_from_slice(&parse::EOF_MAGIC.to_le_bytes());
            out
        };

        // Non-zero size with empty chunks.
        let non_zero_empty = encode(vec![FileMapping {
            filename: Some("bad.bin".to_owned()),
            size: Some(1024),
            flags: Some(0),
            chunks: vec![],
            ..Default::default()
        }]);
        assert!(DepotManifest::from_bytes(&non_zero_empty).is_err());

        // Missing chunk crc.
        let missing_crc = encode(vec![FileMapping {
            filename: Some("nocrc.bin".to_owned()),
            size: Some(4),
            flags: Some(0),
            chunks: vec![ChunkData {
                sha: Some(vec![1; 20]),
                crc: None,
                offset: Some(0),
                cb_original: Some(4),
                cb_compressed: Some(4),
            }],
            ..Default::default()
        }]);
        assert!(DepotManifest::from_bytes(&missing_crc).is_err());

        // Overlapping chunks.
        let overlapping = encode(vec![FileMapping {
            filename: Some("overlap.bin".to_owned()),
            size: Some(20),
            flags: Some(0),
            chunks: vec![
                ChunkData {
                    sha: Some(vec![1; 20]),
                    crc: Some(1),
                    offset: Some(0),
                    cb_original: Some(12),
                    cb_compressed: Some(12),
                },
                ChunkData {
                    sha: Some(vec![2; 20]),
                    crc: Some(2),
                    offset: Some(8),
                    cb_original: Some(10),
                    cb_compressed: Some(10),
                },
            ],
            ..Default::default()
        }]);
        assert!(DepotManifest::from_bytes(&overlapping).is_err());

        // Chunk extending past file size.
        let oob = encode(vec![FileMapping {
            filename: Some("oob.bin".to_owned()),
            size: Some(10),
            flags: Some(0),
            chunks: vec![ChunkData {
                sha: Some(vec![1; 20]),
                crc: Some(1),
                offset: Some(8),
                cb_original: Some(4),
                cb_compressed: Some(4),
            }],
            ..Default::default()
        }]);
        assert!(DepotManifest::from_bytes(&oob).is_err());

        // Chunk exceeding MAX_CHUNK_UNCOMPRESSED.
        let huge = encode(vec![FileMapping {
            filename: Some("huge.bin".to_owned()),
            size: Some(u64::from(u32::MAX)),
            flags: Some(0),
            chunks: vec![ChunkData {
                sha: Some(vec![1; 20]),
                crc: Some(1),
                offset: Some(0),
                cb_original: Some(MAX_CHUNK_UNCOMPRESSED + 1),
                cb_compressed: Some(16),
            }],
            ..Default::default()
        }]);
        assert!(DepotManifest::from_bytes(&huge).is_err());
    }

    fn read_fixture(name: &str) -> Option<Vec<u8>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("failed to read fixture {}: {e}", path.display()),
        }
    }

    #[test]
    fn parses_real_plaintext_fixture() {
        let Some(bytes) = read_fixture("space war, decrypted filenames.manifest") else {
            return;
        };
        let manifest = DepotManifest::from_bytes(&bytes).expect("real manifest parses");
        assert_eq!(manifest.depot_id(), 481);
        assert_eq!(manifest.manifest_gid(), 3_183_503_801_510_301_321);
        assert!(!manifest.filenames_encrypted());
        assert!(
            manifest
                .files()
                .iter()
                .any(|f| f.path.ends_with("controller.vdf"))
        );
    }

    #[test]
    fn parses_real_encrypted_fixture_and_decrypts() {
        let Some(bytes) = read_fixture("aion 2, encrypted filenames.manifest") else {
            return;
        };
        let Some(key_bytes) = read_fixture("aion 2 key.txt") else {
            return;
        };
        let key = std::str::from_utf8(&key_bytes).expect("utf8 key");
        let manifest = DepotManifest::from_bytes(&bytes).expect("real manifest parses");
        assert_eq!(manifest.depot_id(), 3_393_111);
        assert_eq!(manifest.manifest_gid(), 9_124_639_090_373_514_581);
        assert!(manifest.filenames_encrypted());
        assert_eq!(manifest.files().len(), 1375);
        assert!(
            manifest
                .files()
                .iter()
                .all(|f| f.chunks.windows(2).all(|w| w[0].offset < w[1].offset))
        );
        assert!(
            manifest
                .files()
                .iter()
                .all(|f| f.path.chars().all(|c| c.is_ascii_alphanumeric()
                    || c.is_ascii_whitespace()
                    || matches!(c, '+' | '/' | '=')))
        );

        let mut manifest = manifest;
        manifest
            .decrypt_filenames(key)
            .expect("decrypts real-world names");
        assert!(!manifest.filenames_encrypted());
        assert!(manifest.files().iter().all(|f| !f.path.is_empty()));
        assert!(
            manifest
                .files()
                .iter()
                .any(|f| f.path.contains('/') || f.path.contains('.'))
        );
    }
}
