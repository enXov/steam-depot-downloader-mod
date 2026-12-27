//! Typed, validated download configuration - the library equivalent of the mod's CLI
//! parameters `-app`, `-manifestfile` + `-depotkeys` (paired), `-dir` and `-max-downloads`.
//!
//! Depot id and manifest gid do not exist as inputs: the manifest's own metadata carries both,
//! and each manifest is paired with its depot's 64-character hex key.

use std::fmt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::util;

/// Default concurrent chunk downloads when `.max_downloads(..)` is not specified.
pub const DEFAULT_MAX_DOWNLOADS: usize = 8;

/// Upper bound on concurrent chunk downloads accepted by [`DownloadRequestBuilder::max_downloads`].
///
/// Prevents absurd values (e.g. `usize::MAX`) from panicking inside `tokio::sync::Semaphore::new`
/// or exhausting OS file descriptors and memory.
pub const MAX_CONCURRENT_DOWNLOADS: usize = 256;

/// Where the bytes of one depot's manifest come from - the library equivalent of
/// `-manifestfile <file>`.
///
/// Construct it implicitly: an owned path becomes [`ManifestSource::File`], an owned byte
/// buffer becomes [`ManifestSource::Bytes`] - `.depots([(PathBuf::from("a.manifest"), key)])`
/// and `.depots([(manifest_bytes, key)])` both just work. Ownership is taken on purpose
/// (standard Rust API practice): the library never clones your manifest behind your back, and
/// if you need to keep a copy, cloning it in your own code makes that cost explicit. Paths
/// stay `PathBuf`-typed - the safe, validated path representation Rust gives you. The
/// manifest must be a **raw `.manifest` file**.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum ManifestSource {
    /// Load the manifest from a file on disk.
    File(PathBuf),
    /// Manifest bytes already in memory (e.g. received over IPC or fetched by the caller).
    Bytes(Vec<u8>),
}

impl fmt::Debug for ManifestSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestSource::File(path) => f.debug_tuple("File").field(path).finish(),
            ManifestSource::Bytes(bytes) => {
                write!(f, "Bytes({} bytes)", bytes.len())
            }
        }
    }
}

impl From<PathBuf> for ManifestSource {
    fn from(path: PathBuf) -> Self {
        ManifestSource::File(path)
    }
}

impl From<Vec<u8>> for ManifestSource {
    fn from(bytes: Vec<u8>) -> Self {
        ManifestSource::Bytes(bytes)
    }
}

/// One depot download, fully resolved and validated: manifest source + raw AES-256 key bytes
/// (zeroized on drop and redacted in [`fmt::Debug`]).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DepotSpec {
    pub(crate) manifest: ManifestSource,
    pub(crate) key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for DepotSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DepotSpec")
            .field("manifest", &self.manifest)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// A fully validated download request. Build it with [`DownloadRequest::builder`].
///
/// Depot keys are redacted in [`fmt::Debug`] output and zeroized when dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadRequest {
    pub(crate) app_id: u32,
    pub(crate) depots: Vec<DepotSpec>,
    pub(crate) output_dir: PathBuf,
    pub(crate) max_downloads: usize,
    pub(crate) verify_all: bool,
}

impl DownloadRequest {
    /// Start building a request.
    pub fn builder() -> DownloadRequestBuilder {
        DownloadRequestBuilder::default()
    }

    #[must_use]
    pub fn app_id(&self) -> u32 {
        self.app_id
    }

    #[must_use]
    pub fn output_dir(&self) -> &Path {
        &self.output_dir
    }

    #[must_use]
    pub fn max_downloads(&self) -> usize {
        self.max_downloads
    }

    #[must_use]
    pub fn verify_all(&self) -> bool {
        self.verify_all
    }
}

/// Builder for [`DownloadRequest`].
#[derive(Clone, Default)]
pub struct DownloadRequestBuilder {
    app_id: Option<u32>,
    depots: Vec<(ManifestSource, Zeroizing<String>)>,
    output_dir: Option<PathBuf>,
    max_downloads: Option<usize>,
    verify_all: bool,
}

impl fmt::Debug for DownloadRequestBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadRequestBuilder")
            .field("app_id", &self.app_id)
            .field("depots_count", &self.depots.len())
            .field("output_dir", &self.output_dir)
            .field("max_downloads", &self.max_downloads)
            .field("verify_all", &self.verify_all)
            .finish()
    }
}

impl DownloadRequestBuilder {
    /// The owning app id (CLI: `-app <#>`). Required.
    #[must_use]
    pub fn app_id(mut self, app_id: u32) -> Self {
        self.app_id = Some(app_id);
        self
    }

    /// The depots to download: each is a `(manifest, depot_key)` pair - a raw `.manifest`
    /// (path or bytes) plus that depot's 64-character hex AES-256 key (CLI: `-manifestfile` +
    /// `-depotkeys`).
    ///
    /// Depot id and manifest gid are read from the manifest's metadata, so neither needs to be
    /// provided - and a key cannot be paired with the wrong depot by accident.
    ///
    /// ```
    /// # use std::path::PathBuf;
    /// # use steam_depot_downloader_mod::DownloadRequest;
    /// let req = DownloadRequest::builder()
    ///     .app_id(730)
    ///     .depots([
    ///         (PathBuf::from("731_7617088375292372759.manifest"), "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
    ///         (PathBuf::from("732_123.manifest"), "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"),
    ///     ])
    ///     .output_dir("out")
    ///     .build();
    /// assert!(req.is_ok());
    /// ```
    #[must_use]
    pub fn depots(
        mut self,
        depots: impl IntoIterator<Item = (impl Into<ManifestSource>, impl Into<String>)>,
    ) -> Self {
        self.depots.extend(
            depots
                .into_iter()
                .map(|(m, key)| (m.into(), Zeroizing::new(key.into()))),
        );
        self
    }

    /// Where the files go (CLI: `-dir <installdir>`). Required and must be non-empty.
    #[must_use]
    pub fn output_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.output_dir = Some(path.into());
        self
    }

    /// Max concurrent chunk downloads (CLI: `-max-downloads <#>`).
    ///
    /// Defaults to [`DEFAULT_MAX_DOWNLOADS`] (`8`). Must be in `1..=MAX_CONCURRENT_DOWNLOADS`.
    #[must_use]
    pub fn max_downloads(mut self, max_downloads: usize) -> Self {
        self.max_downloads = Some(max_downloads);
        self
    }

    /// Force full chunk-by-chunk verification of every existing file even when updating to a
    /// new manifest (disables the SHA-1 fast-skip optimization). Default: `false`.
    #[must_use]
    pub fn verify_all(mut self, verify_all: bool) -> Self {
        self.verify_all = verify_all;
        self
    }

    /// Validate and finish.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] when required fields are missing, `output_dir` is empty,
    /// `max_downloads` is outside `1..=MAX_CONCURRENT_DOWNLOADS`, or any depot key is not 64
    /// valid hex characters.
    pub fn build(self) -> Result<DownloadRequest> {
        let app_id = self
            .app_id
            .ok_or_else(|| Error::InvalidConfig("missing app id - call .app_id(..)".to_owned()))?;

        if self.depots.is_empty() {
            return Err(Error::InvalidConfig(
                "no depots - call .depots([(manifest, key), ..])".to_owned(),
            ));
        }

        let output_dir = self.output_dir.ok_or_else(|| {
            Error::InvalidConfig("missing output directory - call .output_dir(..)".to_owned())
        })?;
        if output_dir.as_os_str().is_empty() {
            return Err(Error::InvalidConfig(
                "output directory must not be empty".to_owned(),
            ));
        }

        let max_downloads = match self.max_downloads {
            None => DEFAULT_MAX_DOWNLOADS,
            Some(0) => {
                return Err(Error::InvalidConfig(
                    "max_downloads must be at least 1".to_owned(),
                ));
            }
            Some(n) if n > MAX_CONCURRENT_DOWNLOADS => {
                return Err(Error::InvalidConfig(format!(
                    "max_downloads ({n}) exceeds maximum allowed ({MAX_CONCURRENT_DOWNLOADS})"
                )));
            }
            Some(n) => n,
        };

        let depots = self
            .depots
            .into_iter()
            .map(|(manifest, key)| {
                let parsed = util::parse_hex_key(&key).ok_or_else(|| {
                    Error::InvalidConfig(format!(
                        "depot '{}' has an invalid depot key: expected exactly 64 hex characters",
                        match &manifest {
                            ManifestSource::File(path) => path.display().to_string(),
                            ManifestSource::Bytes(_) => "<in-memory manifest>".to_owned(),
                        }
                    ))
                })?;
                Ok(DepotSpec {
                    manifest,
                    key: Zeroizing::new(parsed),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(DownloadRequest {
            app_id,
            depots,
            output_dir,
            max_downloads,
            verify_all: self.verify_all,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn builder_requires_app_depots_and_output_dir() {
        assert!(DownloadRequest::builder().build().is_err());
        assert!(DownloadRequest::builder().app_id(730).build().is_err());
        assert!(
            DownloadRequest::builder()
                .app_id(730)
                .depots([(PathBuf::from("x.manifest"), &"4".repeat(64))])
                .build()
                .is_err()
        );
        assert!(
            DownloadRequest::builder()
                .app_id(730)
                .depots([(PathBuf::from("x.manifest"), "4".repeat(64))])
                .output_dir("")
                .build()
                .is_err()
        );
        assert!(
            DownloadRequest::builder()
                .app_id(730)
                .depots([(PathBuf::from("x.manifest"), &"4".repeat(64))])
                .output_dir("out")
                .build()
                .is_ok()
        );
    }

    #[test]
    fn builder_defaults_and_bounds() {
        let req = DownloadRequest::builder()
            .app_id(1)
            .depots([(PathBuf::from("x.manifest"), "4".repeat(64))])
            .depots([(vec![1, 2, 3], "a".repeat(64))])
            .output_dir("out")
            .build()
            .expect("valid");
        assert_eq!(req.max_downloads(), DEFAULT_MAX_DOWNLOADS);
        assert!(!req.verify_all());

        // Zero or excessive max_downloads are rejected up front.
        assert!(
            DownloadRequest::builder()
                .app_id(1)
                .depots([(PathBuf::from("x.manifest"), "4".repeat(64))])
                .output_dir("out")
                .max_downloads(0)
                .build()
                .is_err()
        );
        assert!(
            DownloadRequest::builder()
                .app_id(1)
                .depots([(PathBuf::from("x.manifest"), "4".repeat(64))])
                .output_dir("out")
                .max_downloads(MAX_CONCURRENT_DOWNLOADS + 1)
                .build()
                .is_err()
        );
    }

    #[test]
    fn debug_redacts_keys_and_summarizes_bytes() {
        let secret_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let req = DownloadRequest::builder()
            .app_id(730)
            .depots([(vec![0xAB; 512], secret_key)])
            .output_dir("out")
            .build()
            .expect("valid");
        let debug = format!("{req:?}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        assert!(debug.contains("Bytes(512 bytes)"), "{debug}");
        assert!(!debug.contains("0123456789"), "{debug}");
        assert!(!debug.contains("171, 171"), "{debug}");
    }

    #[test]
    fn invalid_key_names_the_offending_manifest() {
        let err = DownloadRequest::builder()
            .app_id(1)
            .depots([(PathBuf::from("my_manifest.manifest"), "tooshort")])
            .output_dir("out")
            .build()
            .expect_err("invalid key");
        let message = err.to_string();
        assert!(message.contains("my_manifest.manifest"), "{message}");
        assert!(message.contains("64 hex"), "{message}");
    }

    #[test]
    fn manifest_source_conversions() {
        assert!(matches!(
            ManifestSource::from(PathBuf::from("x.manifest")),
            ManifestSource::File(_)
        ));
        assert!(matches!(
            ManifestSource::from(vec![1, 2]),
            ManifestSource::Bytes(_)
        ));
    }
}
