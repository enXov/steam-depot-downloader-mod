//! # steam-depot-downloader-mod
//!
//! A Rust library for downloading Steam depot content using **user-supplied depot keys** and
//! **manifest files** - a port of the behavior added by
//! [DepotDownloaderMod](https://github.com/SteamAutoCracks/DepotDownloaderMod) (itself a fork of
//! [DepotDownloader](https://github.com/SteamRE/DepotDownloader)), built on top of the
//! [`steam-protobuf-rs`](https://crates.io/crates/steam-protobuf-rs) message definitions.
//!
//! Unlike a CLI port, this crate is designed to be **embedded** - in GUI applications, CLIs,
//! services, anything that needs depot downloads without shelling out:
//!
//! - all input is typed - each depot is a `(manifest, hex key)` pair, no argv parsing;
//! - downloads stream [`ProgressEvent`]s over a channel (forward them to your UI as you like);
//! - every download is cancellable through a [`CancellationToken`];
//! - failed depots never take down their siblings - per-depot structured failures land in the
//!   final [`DownloadReport`].
//!
//! ## Behavior model (Steam-like verify / update)
//!
//! After a successful download the crate stores bookkeeping inside
//! `<output_dir>/.DepotDownloader/` (a `depots.json` state file and a copy of the installed
//! manifest). Subsequent runs are fully dynamic:
//!
//! - **same manifest again** - every file is re-verified chunk-by-chunk (Adler-32, exactly like
//!   Steam's "verify integrity of game files"); only corrupt/missing chunks are re-downloaded;
//! - **a new manifest for the same depot** -> files whose SHA-1 changed (or are new) are
//!   verified chunk-by-chunk and only the differing chunks are fetched - this is how Steam
//!   updates games; unchanged files are skipped without even being read (unless
//!   [`DownloadRequestBuilder::verify_all`] is enabled);
//! - **anything not listed in the manifest is left alone and never deleted** (Steam behaves
//!   the same way): mods, custom configs and other user files survive every download.
//!
//! Missing files (including config files wiped between versions) are simply downloaded -
//! verification is per-chunk, so "missing" and "corrupt" are the same problem.
//!
//! ## Scope
//!
//! This is a port of the *mod's* feature set: user-supplied depot keys + user-supplied
//! manifest files + CDN chunk downloads. See the crate's README on GitHub for the
//! full list of what it deliberately does not do (no Steam login, no PICS, no request codes).
//!
//! ## Quick start
//!
//! ```no_run
//! use std::path::PathBuf;
//! use steam_depot_downloader_mod::{DepotDownloader, DownloadRequest, ProgressEvent};
//!
//! # async fn example() -> steam_depot_downloader_mod::Result<()> {
//! let request = DownloadRequest::builder()
//!     .app_id(730)
//!     // each depot: (raw .manifest file, that depot's 64-char hex key).
//!     // Depot id + manifest gid are read from the manifest's own metadata.
//!     .depots([(
//!         PathBuf::from("731_7617088375292372759.manifest"),
//!         "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
//!     )])
//!     .output_dir("./out")
//!     .build()?;
//!
//! let downloader = DepotDownloader::new()?;
//! let mut handle = downloader.download(request);
//!
//! while let Some(event) = handle.events().recv().await {
//!     match event {
//!         ProgressEvent::ChunkCompleted { total_downloaded, total_uncompressed, .. } => {
//!             println!("downloaded {total_downloaded} ({total_uncompressed} uncompressed)");
//!         }
//!         ProgressEvent::Finished { .. } => break,
//!         _ => {}
//!     }
//! }
//!
//! let report = handle.join().await?;
//! assert!(!report.has_failures());
//! # Ok(())
//! # }
//! ```

#![deny(rustdoc::broken_intra_doc_links)]

mod cdn;
mod config;
mod download;
mod error;
mod fileio;
mod manifest;
mod progress;
mod state;
mod util;

// Compiles the README's Rust examples as doctests, keeping them honest without inlining the
// README into the rendered API docs (the two stay separate on purpose).
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub use cdn::CdnServer;
pub use config::{
    DEFAULT_MAX_DOWNLOADS, DownloadRequest, DownloadRequestBuilder, MAX_CONCURRENT_DOWNLOADS,
    ManifestSource,
};
pub use error::{DepotError, Error, ErrorKind, Result};
pub use manifest::{DepotManifest, ManifestChunk, ManifestFile, flags};
pub use progress::{DepotReport, DownloadHandle, DownloadReport, ProgressEvent};
// Re-export public dependency types that appear in public API signatures so callers never have to
// pin matching crate versions just to name them.
pub use reqwest;
pub use tokio::sync::mpsc::Receiver as EventReceiver;
pub use tokio_util::sync::CancellationToken;

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_REDIRECT_HOPS: usize = 3;

/// The public client used to run [`DownloadRequest`]s.
///
/// Owns a shared HTTP client and, optionally, an explicit CDN server list (see
/// [`DepotDownloaderBuilder::cdn_servers`] - useful for LAN caches and tests).
#[derive(Clone, Debug)]
pub struct DepotDownloader {
    http: reqwest::Client,
    cdn_server_override: Option<Arc<Vec<CdnServer>>>,
}

impl DepotDownloader {
    /// Create a downloader with the default HTTP configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] if the underlying TLS/HTTP client fails to initialize.
    pub fn new() -> Result<Self> {
        Self::builder().build()
    }

    /// Start configuring a downloader.
    pub fn builder() -> DepotDownloaderBuilder {
        DepotDownloaderBuilder {
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            no_proxy: false,
            cdn_servers: None,
        }
    }

    /// Start a download.
    ///
    /// Returns immediately; the actual work runs on the current Tokio runtime. Consume progress
    /// via [`DownloadHandle::events`] and obtain the final result via [`DownloadHandle::join`].
    ///
    /// **Note:** Dropping the returned [`DownloadHandle`] cancels the download.
    ///
    /// # Panics
    ///
    /// Panics if called outside of a Tokio runtime context.
    #[must_use = "dropping the returned DownloadHandle immediately cancels the download"]
    pub fn download(&self, request: DownloadRequest) -> DownloadHandle {
        self.download_with_token(request, &CancellationToken::new())
    }

    /// Start a download linked to a caller-supplied [`CancellationToken`].
    ///
    /// Cancelling either the passed token or [`DownloadHandle::cancel`] cancels the download
    /// (the engine uses a child token, so cancelling the handle never cancels the caller's
    /// parent token).
    ///
    /// # Panics
    ///
    /// Panics if called outside of a Tokio runtime context.
    #[must_use = "dropping the returned DownloadHandle immediately cancels the download"]
    pub fn download_with_token(
        &self,
        request: DownloadRequest,
        parent_cancel: &CancellationToken,
    ) -> DownloadHandle {
        let (tx, rx) = mpsc::channel::<ProgressEvent>(4096);
        let cancel = parent_cancel.child_token();

        let engine = download::DownloadEngine::new(
            self.http.clone(),
            request,
            tx,
            cancel.clone(),
            self.cdn_server_override.clone(),
        );
        let task = tokio::spawn(engine.run());

        DownloadHandle::new(rx, cancel, task)
    }

    /// Query Steam's public content server directory, exactly as [`DepotDownloader::download`]
    /// would.
    ///
    /// Useful for UIs that want to show connectivity up front, or to inspect the list before
    /// pinning a subset via [`DepotDownloaderBuilder::cdn_servers`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`], [`Error::HttpStatus`], [`Error::CdnDirectory`], or
    /// [`Error::NoCdnServers`].
    pub async fn cdn_servers(&self) -> Result<Vec<CdnServer>> {
        cdn::directory::fetch_servers(&self.http).await
    }
}

/// Builder for [`DepotDownloader`].
#[derive(Clone, Debug)]
pub struct DepotDownloaderBuilder {
    connect_timeout: Duration,
    read_timeout: Duration,
    request_timeout: Duration,
    no_proxy: bool,
    cdn_servers: Option<Vec<CdnServer>>,
}

impl DepotDownloaderBuilder {
    /// TCP connect timeout for CDN requests (SteamKit default: 10s).
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Idle read timeout between bytes on a CDN response stream (default: 15s).
    ///
    /// Detects stalled/blackholed CDN nodes much faster than the total request timeout while
    /// letting slow links making steady progress finish.
    #[must_use]
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Total per-request timeout for CDN chunk requests (SteamKit default: 60s).
    #[must_use]
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Ignore environment and OS proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, system proxy).
    #[must_use]
    pub fn no_proxy(mut self) -> Self {
        self.no_proxy = true;
        self
    }

    /// Use an explicit CDN server list instead of querying Steam's public directory.
    ///
    /// Servers are used in the given order. This mirrors what DepotDownloader's
    /// `-use-lancache` achieves (point it at a local cache) and is what the crate's own
    /// offline tests use.
    #[must_use]
    pub fn cdn_servers(mut self, servers: impl IntoIterator<Item = CdnServer>) -> Self {
        self.cdn_servers = Some(servers.into_iter().collect());
        self
    }

    /// Build the client.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] if an empty `cdn_servers` list was supplied, or
    /// [`Error::Http`] if the underlying HTTP/TLS client fails to initialize.
    pub fn build(self) -> Result<DepotDownloader> {
        if let Some(servers) = &self.cdn_servers
            && servers.is_empty()
        {
            return Err(Error::InvalidConfig(
                "cdn_servers override must not be empty".to_owned(),
            ));
        }

        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= MAX_REDIRECT_HOPS {
                return attempt.error("too many redirects");
            }
            // Never permit an HTTPS request to downgrade to plaintext HTTP via redirect.
            if attempt
                .previous()
                .iter()
                .any(|prev| prev.scheme().eq_ignore_ascii_case("https"))
                && !attempt.url().scheme().eq_ignore_ascii_case("https")
            {
                return attempt.error("refusing HTTPS to HTTP downgrade redirect");
            }
            attempt.follow()
        });

        let mut builder = reqwest::Client::builder()
            .connect_timeout(self.connect_timeout)
            .read_timeout(self.read_timeout)
            .timeout(self.request_timeout)
            .pool_max_idle_per_host(16)
            .pool_idle_timeout(Duration::from_secs(30))
            .redirect(redirect_policy)
            .user_agent(concat!(
                "steam-depot-downloader-mod/",
                env!("CARGO_PKG_VERSION")
            ));

        if self.no_proxy {
            builder = builder.no_proxy();
        }

        #[cfg(all(
            target_os = "android",
            any(feature = "rustls", feature = "rustls-no-provider")
        ))]
        let builder = {
            // `reqwest`'s default `rustls-platform-verifier` panics on Android unless the host
            // app wires up JNI context initialization and a companion Gradle dependency. Passing
            // Mozilla's bundled root CAs via `tls_certs_only` bypasses the platform verifier so
            // the crate works zero-config on Android too.
            let certs = webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|cert| reqwest::Certificate::from_der(cert.as_ref()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            builder.tls_certs_only(certs)
        };

        let http = builder.build()?;

        Ok(DepotDownloader {
            http,
            cdn_server_override: self.cdn_servers.map(Arc::new),
        })
    }
}
