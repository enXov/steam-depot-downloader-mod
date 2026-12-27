//! Progress reporting: a channel of [`ProgressEvent`]s plus a [`DownloadHandle`] combining
//! the event stream, a cancellation token, and the final [`DownloadReport`].

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::{DepotError, Error, Result};

/// Everything the download engine reports while working.
///
/// # Backpressure and delivery guarantees
///
/// Lifecycle events (`ServerListLoaded`, `ManifestLoaded`, `DepotStarted`, `FileCompleted`,
/// `DepotCompleted`, `DepotFailed`, `Finished`) are sent reliably unless cancelled.
///
/// [`ProgressEvent::ChunkCompleted`] fires up to once per downloaded chunk (~1 MiB uncompressed)
/// and is **best-effort (lossy under backpressure)**: if the consumer falls behind the channel
/// capacity, intermediate `ChunkCompleted` updates are dropped rather than stalling downloads.
/// Always read the cumulative counters (`file_bytes_completed`, `total_downloaded`,
/// `total_uncompressed`) instead of summing per-event increments.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProgressEvent {
    /// The CDN server list is known (queried from Steam or supplied explicitly).
    ServerListLoaded { servers: usize },

    /// A depot's manifest was parsed (before filenames are decrypted / keys are checked).
    ManifestLoaded {
        depot_id: u32,
        manifest_gid: u64,
        /// Unix time the manifest was created upstream.
        creation_unix: u32,
    },

    /// Started working on a depot.
    DepotStarted {
        depot_id: u32,
        manifest_gid: u64,
        files_total: usize,
        /// Sum of uncompressed sizes of all content files in the manifest.
        bytes_total: u64,
    },

    /// An existing file is about to be re-verified chunk-by-chunk (Steam-style verify).
    FileVerifying { depot_id: u32, path: PathBuf },

    /// Started (pre-allocating or reusing) a file.
    FileStarted {
        depot_id: u32,
        path: PathBuf,
        size: u64,
    },

    /// One chunk was downloaded, decrypted, verified and written (best-effort; may be dropped
    /// if the consumer lags behind).
    ChunkCompleted {
        depot_id: u32,
        path: PathBuf,
        /// Bytes of *this file* now fully in place (including reused/verified ones).
        file_bytes_completed: u64,
        file_size: u64,
        /// This chunk's compressed network size.
        downloaded_increment: u64,
        /// This chunk's uncompressed size written to disk.
        uncompressed_increment: u64,
        /// Whole-run cumulative compressed network bytes fetched so far.
        total_downloaded: u64,
        /// Whole-run cumulative uncompressed bytes downloaded so far (excludes skipped/reused
        /// bytes already on disk).
        total_uncompressed: u64,
    },

    /// A file is fully written (possibly with 0 network bytes if everything was reused).
    FileCompleted {
        depot_id: u32,
        path: PathBuf,
        /// Cumulative content bytes of completed files within this depot (including reused/skipped).
        depot_bytes_completed: u64,
        depot_bytes_total: u64,
    },

    /// Depot finished successfully; state has been committed.
    DepotCompleted {
        depot_id: u32,
        manifest_gid: u64,
        downloaded_bytes: u64,
    },

    /// A depot failed. Other depots continue unaffected; structured details are also in the final
    /// [`DownloadReport`].
    DepotFailed {
        /// `None` if failure happened before the depot id was resolved.
        depot_id: Option<u32>,
        error: DepotError,
    },

    /// Everything is done. The same report is returned by [`DownloadHandle::join`].
    Finished { report: DownloadReport },
}

/// Summary of one depot at the end of a run.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DepotReport {
    pub depot_id: Option<u32>,
    pub manifest_gid: Option<u64>,
    /// Content files in the manifest (when the manifest was parsed before failure).
    pub files: usize,
    /// Uncompressed bytes across all content files (when known).
    pub bytes_total: u64,
    /// Network bytes actually fetched for this depot (including partial progress before failure).
    pub downloaded_bytes: u64,
    /// Structured failure details if the depot failed.
    pub error: Option<DepotError>,
}

impl DepotReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.error.is_none()
    }
}

/// Final outcome of a download run.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DownloadReport {
    pub app_id: u32,
    pub depots: Vec<DepotReport>,
    /// Total compressed network bytes fetched across all depots in this run.
    pub downloaded_bytes: u64,
    /// Total uncompressed bytes downloaded and written across this run (excludes bytes that
    /// were already intact on disk and skipped/reused).
    pub uncompressed_bytes: u64,
    pub duration: Duration,
}

impl DownloadReport {
    /// Iterate the depots that failed.
    pub fn failed(&self) -> impl Iterator<Item = &DepotReport> {
        self.depots.iter().filter(|d| d.error.is_some())
    }

    /// `true` when at least one depot failed.
    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.depots.iter().any(|d| d.error.is_some())
    }

    /// `true` when every depot succeeded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.depots.iter().all(DepotReport::is_ok)
    }
}

impl Drop for DownloadHandle {
    /// Dropping the handle cancels the download: a consumer that walks away should never leave
    /// an orphaned engine running. (After [`DownloadHandle::join`] this is a no-op.)
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Handle for a running download: event stream + cancellation + final result.
///
/// # Dropping cancels the download
///
/// Unlike [`tokio::task::JoinHandle`], dropping a `DownloadHandle` **cancels** the running
/// download so an abandoned handle never leaves orphaned network or disk tasks behind. Always
/// await [`DownloadHandle::join`] if you want the download to run to completion.
#[must_use = "dropping a DownloadHandle cancels the download; call .join().await to run to completion"]
pub struct DownloadHandle {
    events: Option<mpsc::Receiver<ProgressEvent>>,
    closed_fallback: Option<mpsc::Receiver<ProgressEvent>>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<Result<DownloadReport>>>,
}

impl fmt::Debug for DownloadHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadHandle")
            .field("events_owned", &self.events.is_some())
            .field("cancelled", &self.cancel.is_cancelled())
            .field("joined", &self.task.is_none())
            .finish()
    }
}

impl DownloadHandle {
    pub(crate) fn new(
        events: mpsc::Receiver<ProgressEvent>,
        cancel: CancellationToken,
        task: tokio::task::JoinHandle<Result<DownloadReport>>,
    ) -> Self {
        DownloadHandle {
            events: Some(events),
            closed_fallback: None,
            cancel,
            task: Some(task),
        }
    }

    /// Mutably borrow the event stream, e.g. `while let Some(ev) = handle.events().recv().await`.
    ///
    /// If [`DownloadHandle::take_events`] has already moved the stream out, this returns an
    /// already-closed receiver whose `recv().await` immediately yields `None`.
    pub fn events(&mut self) -> &mut mpsc::Receiver<ProgressEvent> {
        if let Some(rx) = self.events.as_mut() {
            return rx;
        }
        self.closed_fallback.get_or_insert_with(|| {
            let (_tx, rx) = mpsc::channel(1);
            rx
        })
    }

    /// Move the event stream out - handy when a separate task should drain events while the
    /// handle stays with you for `cancel()`/`join()`.
    ///
    /// Returns `None` if the event stream was already taken.
    pub fn take_events(&mut self) -> Option<mpsc::Receiver<ProgressEvent>> {
        self.events.take()
    }

    /// Clone the cancellation token - e.g. so a UI layer can wire a cancel button from
    /// another task without holding the whole handle.
    #[must_use]
    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Cancel the download. In-flight network requests and blocking loops stop at the next
    /// boundary and [`DownloadHandle::join`] returns [`Error::Cancelled`].
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Wait for completion and get the final report.
    ///
    /// Failing depots are reflected in the report (`report.failed()`); `Err` is reserved for
    /// whole-run failures (cancelled, no CDN servers, …).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Cancelled`] if cancelled, [`Error::NoCdnServers`] /
    /// [`Error::CdnDirectory`] / [`Error::Http`] if server discovery failed, or
    /// [`Error::TaskFailed`] if the internal download task panicked.
    pub async fn join(mut self) -> Result<DownloadReport> {
        // Drop any unread receiver before awaiting so the engine's `events.send(..).await`
        // never blocks on a full buffer when a caller skips reading progress events.
        drop(self.events.take());
        let task = self
            .task
            .take()
            .ok_or_else(|| Error::TaskFailed("download handle was already joined".to_owned()))?;
        task.await.map_err(|e| Error::TaskFailed(e.to_string()))?
    }
}
