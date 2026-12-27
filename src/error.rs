//! Error types and structured failure taxonomy for the crate.

use std::fmt;
use std::path::PathBuf;

/// Convenience alias used by every public API in this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Machine-readable classification of an [`Error`] or [`DepotError`].
///
/// Use this to branch on failure causes programmatically (for example distinguishing a wrong
/// depot key from a network outage, HTTP 404, or local disk error) without matching error text.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ErrorKind {
    /// Invalid [`crate::DownloadRequest`] or [`crate::DepotDownloaderBuilder`] settings.
    InvalidConfig,
    /// Malformed or unsupported `.manifest` input.
    Manifest,
    /// Depot key failed to decrypt manifest filenames or chunk payloads.
    WrongDepotKey,
    /// Transport, DNS, TLS, or timeout error while talking to a CDN or Steam directory.
    Network,
    /// CDN or Steam directory returned a non-success HTTP status code.
    HttpStatus,
    /// No usable CDN servers were returned or configured.
    NoCdnServers,
    /// Failed to fetch or decode Steam's content server directory.
    CdnDirectory,
    /// A chunk could not be unpacked or did not match its expected framing/size.
    CorruptChunk,
    /// A decompressed chunk failed its integrity checksum (Adler-32, CRC32, or SHA-1).
    ChecksumMismatch,
    /// Local filesystem I/O failure (e.g. disk full, permissions, invalid path).
    Io,
    /// Download was cancelled via [`crate::DownloadHandle::cancel`] or token cancellation.
    Cancelled,
    /// An internal background task failed unexpectedly.
    TaskFailed,
}

/// Serializable, structured error reported for an individual failed depot in
/// [`crate::ProgressEvent::DepotFailed`] and [`crate::DepotReport::error`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepotError {
    /// Coarse machine-readable failure category.
    pub kind: ErrorKind,
    /// Human-readable error description.
    pub message: String,
    /// HTTP status code when `kind == ErrorKind::HttpStatus`.
    pub http_status: Option<u16>,
}

impl DepotError {
    /// Whether this failure indicates a wrong depot key (manifest or chunk decryption failed).
    #[must_use]
    pub fn is_wrong_key(&self) -> bool {
        self.kind == ErrorKind::WrongDepotKey
    }
}

impl fmt::Display for DepotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<&Error> for DepotError {
    fn from(error: &Error) -> Self {
        DepotError {
            kind: error.kind(),
            message: error.to_string(),
            http_status: error.http_status(),
        }
    }
}

/// Every failure mode of the crate.
///
/// For downloads specifically, failure of an individual depot is normally surfaced via
/// [`crate::ProgressEvent::DepotFailed`] and the final [`crate::DownloadReport`] instead of
/// aborting the whole run - [`DepotError`] is derived from this type.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The [`crate::DownloadRequest`] or [`crate::DepotDownloaderBuilder`] configuration is
    /// invalid (missing app id, no depots, bad key hex, zero max downloads, …).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// A manifest file/blob could not be parsed or failed structural validation.
    #[error("invalid depot manifest: {0}")]
    Manifest(String),

    /// Encrypted manifest filenames could not be decrypted (wrong depot key, corrupt data).
    #[error("failed to decrypt manifest filenames: {0}")]
    ManifestNameDecrypt(String),

    /// Chunk decryption failed (AES-256-CBC/PKCS7 error or unrecognized post-decrypt header;
    /// almost always a wrong depot key).
    #[error("failed to decrypt depot chunk {chunk_id}: {reason}")]
    DecryptFailed { chunk_id: String, reason: String },

    /// `reqwest`-level network error.
    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),

    /// The CDN or Steam directory answered with a non-success HTTP status.
    #[error("CDN returned HTTP {status} for {url}")]
    HttpStatus { status: u16, url: String },

    /// The Steam content server directory returned no usable servers.
    #[error("Steam returned no usable CDN servers")]
    NoCdnServers,

    /// The content server directory response could not be decoded.
    #[error("failed to query Steam's content server directory: {0}")]
    CdnDirectory(String),

    /// A downloaded chunk failed to unpack or had invalid framing/size.
    #[error("invalid depot chunk {chunk_id}: {reason}")]
    Chunk { chunk_id: String, reason: String },

    /// Final integrity verification (Adler-32, CRC32, or SHA-1) of a chunk failed.
    #[error(
        "checksum mismatch for chunk {chunk_id}: expected adler32 {expected:08x}, computed {actual:08x} (corrupt download or wrong depot key?)"
    )]
    Checksum {
        chunk_id: String,
        expected: u32,
        actual: u32,
    },

    /// Plain I/O error where no path made contextual sense.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// I/O error attached to a specific path.
    #[error("I/O error on {}: {source}", path.display())]
    IoWithPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The download was cancelled through [`crate::DownloadHandle::cancel`].
    #[error("download cancelled")]
    Cancelled,

    /// An internal task failed before it could finish.
    #[error("download task failed: {0}")]
    TaskFailed(String),
}

impl Error {
    /// Coarse machine-readable classification for programmatic handling.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::InvalidConfig(_) => ErrorKind::InvalidConfig,
            Error::Manifest(_) => ErrorKind::Manifest,
            Error::ManifestNameDecrypt(_) | Error::DecryptFailed { .. } => ErrorKind::WrongDepotKey,
            Error::Http(_) => ErrorKind::Network,
            Error::HttpStatus { .. } => ErrorKind::HttpStatus,
            Error::NoCdnServers => ErrorKind::NoCdnServers,
            Error::CdnDirectory(_) => ErrorKind::CdnDirectory,
            Error::Chunk { .. } => ErrorKind::CorruptChunk,
            Error::Checksum { .. } => ErrorKind::ChecksumMismatch,
            Error::Io(_) | Error::IoWithPath { .. } => ErrorKind::Io,
            Error::Cancelled => ErrorKind::Cancelled,
            Error::TaskFailed(_) => ErrorKind::TaskFailed,
        }
    }

    /// `true` if this error is [`Error::Cancelled`].
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Error::Cancelled)
    }

    /// `true` if decryption failed (wrong depot key for manifest names or chunks).
    #[must_use]
    pub fn is_wrong_key(&self) -> bool {
        self.kind() == ErrorKind::WrongDepotKey
    }

    /// HTTP status code if this error is [`Error::HttpStatus`] (or a `reqwest::Error` with status).
    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Error::HttpStatus { status, .. } => Some(*status),
            Error::Http(err) => err.status().map(|s| s.as_u16()),
            _ => None,
        }
    }

    /// Underlying [`std::io::Error`] if this is a local filesystem error.
    #[must_use]
    pub fn io_error(&self) -> Option<&std::io::Error> {
        match self {
            Error::Io(err) | Error::IoWithPath { source: err, .. } => Some(err),
            _ => None,
        }
    }

    /// Whether this error is transient/server-side and eligible for CDN server rotation.
    ///
    /// Mirrors DepotDownloader's retry taxonomy: reqwest transport/protocol/decode/redirect errors,
    /// HTTP 408/425/429/5xx, and corrupt chunk content rotate to another server, while 401/403/404,
    /// wrong depot keys, and local filesystem errors are fatal for the depot.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Error::Http(_) => true,
            Error::HttpStatus { status, .. } => {
                matches!(status, 408 | 425 | 429 | 500..=599)
            }
            Error::Chunk { .. } | Error::Checksum { .. } => true,
            _ => false,
        }
    }

    /// Attach path context to an I/O error.
    pub(crate) fn io_path(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Error {
        let path = path.into();
        move |source| Error::IoWithPath { path, source }
    }

    pub(crate) fn rotates_cdn_server(&self) -> bool {
        self.is_retryable()
    }

    pub(crate) fn to_depot_error(&self) -> DepotError {
        DepotError::from(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rotates_cdn_server_classifies_errors() {
        for status in [408, 425, 429, 500, 502, 503, 504] {
            let err = Error::HttpStatus {
                status,
                url: "https://cdn.example/chunk".to_owned(),
            };
            assert!(err.rotates_cdn_server(), "status {status} should rotate");
            assert_eq!(err.http_status(), Some(status));
            assert_eq!(err.kind(), ErrorKind::HttpStatus);
        }
        assert!(
            Error::Chunk {
                chunk_id: "deadbeef".to_owned(),
                reason: "corrupt".to_owned(),
            }
            .rotates_cdn_server()
        );
        assert!(
            Error::Checksum {
                chunk_id: "deadbeef".to_owned(),
                expected: 1,
                actual: 2,
            }
            .rotates_cdn_server()
        );

        for status in [400, 401, 403, 404] {
            let err = Error::HttpStatus {
                status,
                url: "https://cdn.example/chunk".to_owned(),
            };
            assert!(
                !err.rotates_cdn_server(),
                "status {status} should not rotate"
            );
        }
        let decrypt = Error::DecryptFailed {
            chunk_id: "deadbeef".to_owned(),
            reason: "wrong key".to_owned(),
        };
        assert!(!decrypt.rotates_cdn_server());
        assert!(decrypt.is_wrong_key());
        assert_eq!(decrypt.kind(), ErrorKind::WrongDepotKey);

        assert!(!Error::Cancelled.rotates_cdn_server());
        assert!(Error::Cancelled.is_cancelled());
        assert!(!Error::Manifest("bad".to_owned()).rotates_cdn_server());
        assert!(!Error::NoCdnServers.rotates_cdn_server());
        let io_err = Error::Io(std::io::Error::other("disk"));
        assert!(!io_err.rotates_cdn_server());
        assert!(io_err.io_error().is_some());
    }

    #[test]
    fn depot_error_roundtrips_serde() {
        let err = Error::HttpStatus {
            status: 404,
            url: "https://cdn.example/chunk".to_owned(),
        };
        let depot_err = err.to_depot_error();
        assert_eq!(depot_err.kind, ErrorKind::HttpStatus);
        assert_eq!(depot_err.http_status, Some(404));
        let json = serde_json::to_string(&depot_err).expect("serialize");
        let back: DepotError = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, depot_err);
    }
}
