//! The download orchestrator.
//!
//! Per depot: parse manifest -> ids/key -> pre-match previous install -> plan every file ->
//! run chunk downloads under a shared concurrency semaphore -> commit state. Files are
//! streamed lazily with bounded concurrency; network concurrency is bounded by
//! [`DownloadRequest::max_downloads`].
//!
//! Where the work of a run actually goes, in the order that matters for a fast download:
//!
//! | stage                   | cost                        | treatment |
//! |-------------------------|-----------------------------|-----------|
//! | chunk fetch             | network-bound               | `max_downloads`-wide semaphore; repeated chunks of a file fetched once |
//! | decrypt + decompress    | CPU, per chunk              | CPU-bounded worker gate + pre-expanded `Aes256Dec` + depot-scoped scratch pool |
//! | chunk verify/write      | small                       | positional I/O through `Arc<File>` - no mutex |
//! | file plan (verify run)  | disk + CPU                  | bounded blocking I/O pool + pooled monotonic buffers, offset-ordered reads |
//! | chunk reuse copy        | disk, can be many GB        | skipped when offsets are unchanged; else coalesced runs, pooled copy buffers |
//!
//! Reuse semantics (exactly what the crate docs promise):
//!
//! | situation                                       | behavior                                      |
//! |-------------------------------------------------|-----------------------------------------------|
//! | file missing                                    | download every chunk                          |
//! | same manifest gid as installed                  | verify every chunk (Steam-style verify)       |
//! | new gid, file hash & exec bit unchanged         | skip without reading (unless `verify_all`)    |
//! | new gid, file hash changed, reused chunks kept their offsets | verify on-disk chunks; patch only the changed ones in place |
//! | new gid, file hash changed, reused chunks moved or zero reuse | verify on-disk chunks; rebuild via staging    |
//! | prior install with no/unknown state             | verify against the new manifest in place      |
//!
//! Files on disk that are not listed in the manifest are never touched and never deleted.

use aes::cipher::KeyInit;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::cdn::client::CdnClient;
use crate::cdn::{CdnServer, chunk, directory};
use crate::config::{DepotSpec, DownloadRequest, ManifestSource};
use crate::error::{Error, Result};
use crate::fileio;
use crate::manifest::{DepotManifest, ManifestChunk, ManifestFile};
use crate::progress::{DepotReport, DownloadReport, ProgressEvent};
use crate::state::StateStore;
use crate::util;

/// Largest single `pread`/`pwrite` used when moving a reused chunk into staging.
/// Bounded so the coalescing below keeps memory flat no matter how big a run is.
const COPY_STRIDE: u64 = 4 * 1024 * 1024;

/// How many blocking tasks may copy reused chunks into staging at once. Local disk is the
/// bottleneck there, not the CDN, so this is independent of `max_downloads` and small: an
/// update that reuses most of the old install moves real gigabytes through it.
const COPY_PARALLELISM: usize = 4;

/// Bounds concurrent filesystem blocking ops (`metadata`, `plan_file`, `File::create`,
/// `finalize`). Without this gate, opening/stating dozens of files at once bursts into Tokio's
/// blocking thread pool (default limit 512), spawning hundreds of OS threads and glibc malloc
/// arenas for work that a small pool finishes in milliseconds.
const FILE_IO_PARALLELISM_MIN: usize = 4;
const FILE_IO_PARALLELISM_MAX: usize = 8;

/// Bounds concurrent CPU-heavy chunk decode tasks (AES-256 + zstd/lzma + Adler-32 + `pwrite`).
/// Capped to available CPU cores (clamped here) and `max_downloads` so neither Tokio's blocking
/// pool nor [`chunk::ScratchPool`] grows beyond what the CPU can actually utilize.
const CHUNK_PROCESS_PARALLELISM_MIN: usize = 2;
const CHUNK_PROCESS_PARALLELISM_MAX: usize = 16;

/// Trim pooled verify/copy buffers on check-in if they grew past this high-water mark.
const MAX_RETAINED_IO_BUF: usize = 4 * 1024 * 1024;

fn available_cores() -> usize {
    std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
}

/// Compute `(io_parallelism, process_parallelism)` from the host core count and caller's
/// `max_downloads`, clamped so neither low-core devices nor high-core servers over-allocate
/// blocking threads or scratch buffers.
fn blocking_parallelism(cores: usize, max_downloads: usize) -> (usize, usize) {
    let io_parallelism = cores.clamp(FILE_IO_PARALLELISM_MIN, FILE_IO_PARALLELISM_MAX);
    let process_parallelism = cores
        .clamp(CHUNK_PROCESS_PARALLELISM_MIN, CHUNK_PROCESS_PARALLELISM_MAX)
        .min(max_downloads)
        .max(1);
    (io_parallelism, process_parallelism)
}

/// How many files may be in flight (planning, holding an open handle, waiting on chunks) at
/// once, as a multiple of `max_downloads`, clamped to [`FILE_PARALLELISM_MIN`,
/// `FILE_PARALLELISM_MAX`]. Keeps enough small files queued to saturate the network while
/// staying well within OS open-file limits (lower on macOS where soft `RLIMIT_NOFILE` is 256).
const FILE_PARALLELISM_FACTOR: usize = 4;
const FILE_PARALLELISM_MIN: usize = 32;
#[cfg(target_os = "macos")]
const FILE_PARALLELISM_MAX: usize = 48;
#[cfg(not(target_os = "macos"))]
const FILE_PARALLELISM_MAX: usize = 256;

/// Depot-scoped pool of reusable monotonic byte buffers (used by verification reads and staging
/// copies so multi-GB verify/update passes do not `memset(0)` or `mmap`/`munmap` per chunk/run).
#[derive(Default)]
struct BufPool {
    items: Mutex<Vec<Vec<u8>>>,
}

impl BufPool {
    fn new() -> Self {
        Self::default()
    }

    fn checkout(&self) -> Vec<u8> {
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_default()
    }

    fn checkin(&self, mut buf: Vec<u8>) {
        if buf.capacity() > MAX_RETAINED_IO_BUF {
            buf = Vec::new();
        }
        self.items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(buf);
    }
}

struct BufGuard<'a> {
    pool: &'a BufPool,
    buf: Option<Vec<u8>>,
}

impl<'a> BufGuard<'a> {
    fn checkout(pool: &'a BufPool) -> Self {
        BufGuard {
            pool,
            buf: Some(pool.checkout()),
        }
    }

    fn buf_mut(&mut self) -> &mut Vec<u8> {
        self.buf.as_mut().expect("checked out buffer")
    }
}

impl Drop for BufGuard<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(buf) = self.buf.take()
        {
            self.pool.checkin(buf);
        }
    }
}

/// Zero-allocation offset storage for the common single-offset chunk case.
#[derive(Clone)]
enum ChunkOffsets {
    Single(u64),
    Shared(Arc<[u64]>),
}

impl ChunkOffsets {
    fn from_parts(first: u64, extra: Vec<u64>) -> Self {
        if extra.is_empty() {
            ChunkOffsets::Single(first)
        } else {
            let slice: Arc<[u64]> = std::iter::once(first).chain(extra).collect();
            ChunkOffsets::Shared(slice)
        }
    }

    fn as_slice(&self) -> &[u64] {
        match self {
            ChunkOffsets::Single(offset) => std::slice::from_ref(offset),
            ChunkOffsets::Shared(offsets) => offsets,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

/// How to retrieve raw manifest bytes when committing state at the end of a depot:
/// file-backed manifests drop their in-memory bytes right after parsing and re-read from disk
/// at commit time, saving tens of MiB on large depots.
enum ManifestCommitSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl ManifestCommitSource {
    fn load_bytes(self) -> Result<Vec<u8>> {
        match self {
            ManifestCommitSource::File(path) => std::fs::read(&path).map_err(Error::io_path(&path)),
            ManifestCommitSource::Bytes(bytes) => Ok(bytes),
        }
    }
}

pub(crate) struct DownloadEngine {
    http: reqwest::Client,
    request: DownloadRequest,
    events: mpsc::Sender<ProgressEvent>,
    cancel: CancellationToken,
    server_override: Option<Arc<Vec<CdnServer>>>,
    total_downloaded: Arc<AtomicU64>,
    total_uncompressed: Arc<AtomicU64>,
}

/// A depot failure that remembers how far identification and progress got, so failure reports
/// carry structured counts matching `DownloadReport.downloaded_bytes`.
struct DepotFailure {
    depot_id: Option<u32>,
    manifest_gid: Option<u64>,
    files: usize,
    bytes_total: u64,
    downloaded_bytes: u64,
    error: Error,
}

/// Everything [`DownloadEngine::download_depot`] produces for bookkeeping/state.
struct DepotOutcome {
    depot_id: u32,
    manifest_gid: u64,
    files: usize,
    bytes_total: u64,
    downloaded_bytes: u64,
    manifest_commit: ManifestCommitSource,
}

/// One content file paired with its pre-matched previous-install metadata so `old_manifest`
/// can be dropped before downloads begin.
struct PreparedFile {
    file: ManifestFile,
    rel: PathBuf,
    old_entry_matches: bool,
    old_chunks: Option<Vec<ManifestChunk>>,
}

/// Shared, immutable-per-depot state handed to every file task.
struct DepotCtx<'a> {
    client: &'a CdnClient,
    depot_id: u32,
    cipher: Arc<aes::Aes256Dec>,
    staging_dir: PathBuf,
    output_dir: PathBuf,
    /// `true` when full verification is forced (same manifest gid or `request.verify_all`).
    verify_all: bool,
    depot_cancel: CancellationToken,
    depot_bytes_completed: Arc<AtomicU64>,
    depot_downloaded: Arc<AtomicU64>,
    depot_bytes_total: u64,
    downloads_sem: Arc<Semaphore>,
    /// Caps concurrent chunk-reuse copies (see [`COPY_PARALLELISM`]).
    copies_sem: Arc<Semaphore>,
    /// Caps concurrent filesystem blocking ops (see [`FILE_IO_PARALLELISM_MAX`]).
    io_sem: Arc<Semaphore>,
    /// Caps concurrent chunk decode/verify/write tasks (see [`CHUNK_PROCESS_PARALLELISM_MAX`]).
    process_sem: Arc<Semaphore>,
    /// Scoped scratch buffer pool reused across chunk workers and freed when the depot ends.
    scratch_pool: Arc<chunk::ScratchPool>,
    /// Scoped read buffer pool reused across verification passes.
    verify_bufs: Arc<BufPool>,
    /// Scoped copy buffer pool reused across staging copy runs.
    copy_bufs: Arc<BufPool>,
}

/// How a file's bytes are sourced.
#[derive(Default)]
struct FilePlan {
    /// Chunks that must come from the network.
    downloads: Vec<ManifestChunk>,
    /// Chunks verified on disk that must be copied to a (possibly new) offset in staging.
    copies: Vec<CopyOp>,
    /// Bytes already known-good when the plan starts (drives per-file progress).
    reused_bytes: u64,
    /// Bytes of `reused_bytes` that still have to be copied into staging. Excluded from the
    /// progress seed so copied bytes are counted once, by the copy job that moves them.
    copy_bytes: u64,
    /// Nothing to write at all (content is provably intact on disk).
    skip: bool,
    /// Rebuild through a staging file instead of patching in place.
    staging: bool,
    /// Target does not exist yet -> create + preallocate it fresh.
    fresh: bool,
}

#[derive(Clone, Copy)]
struct CopyOp {
    source_offset: u64,
    dest_offset: u64,
    len: u32,
}

/// One contiguous byte range to move out of the existing install into staging.
#[derive(Clone, Copy)]
struct CopyRun {
    source_offset: u64,
    dest_offset: u64,
    len: u64,
}

/// Turn copy ops into maximal contiguous runs (ops are sorted by ascending destination offset,
/// so this is a single linear pass).
fn coalesce_copy_runs(ops: &[CopyOp]) -> Vec<CopyRun> {
    let mut runs: Vec<CopyRun> = Vec::new();
    for op in ops {
        if op.len == 0 {
            continue;
        }
        let op_len = u64::from(op.len);
        let op_src = op.source_offset;
        let op_dst = op.dest_offset;
        if let Some(last) = runs.last_mut()
            && last.source_offset.checked_add(last.len) == Some(op_src)
            && last.dest_offset.checked_add(last.len) == Some(op_dst)
            && let Some(new_len) = last.len.checked_add(op_len)
        {
            last.len = new_len;
        } else {
            runs.push(CopyRun {
                source_offset: op_src,
                dest_offset: op_dst,
                len: op_len,
            });
        }
    }
    runs
}

/// Group a file's download set by chunk id: each distinct chunk is fetched once, and every
/// further offset holding the same content rides along as an extra write target. Real
/// manifests repeat chunks inside a file (zero padding, repeated blocks) - 17 files of the
/// Aion 2 fixture do. Keeps the (offset-ascending) order of each id's first occurrence.
fn dedup_downloads(mut downloads: Vec<ManifestChunk>) -> Vec<(ManifestChunk, Vec<u64>)> {
    if downloads.len() <= 1 {
        return downloads
            .pop()
            .map(|c| vec![(c, Vec::new())])
            .unwrap_or_default();
    }
    let mut first_by_id: HashMap<[u8; 20], usize> = HashMap::with_capacity(downloads.len());
    let mut grouped: Vec<(ManifestChunk, Vec<u64>)> = Vec::with_capacity(downloads.len());
    for chunk in downloads {
        match first_by_id.get(&chunk.id) {
            // Identical id but a different declared shape would be a corrupt manifest; never
            // guess - fetch it separately and let its own verification decide.
            Some(&index)
                if grouped[index].0.len_uncompressed == chunk.len_uncompressed
                    && grouped[index].0.adler32 == chunk.adler32 =>
            {
                grouped[index].1.push(chunk.offset);
            }
            _ => {
                first_by_id.entry(chunk.id).or_insert(grouped.len());
                grouped.push((chunk, Vec::new()));
            }
        }
    }
    grouped
}

/// Everything one chunk download needs; handed to [`DownloadEngine::download_chunk`].
struct ChunkJob {
    /// Shared, never mutable: positional writes need no lock, so one open handle serves every
    /// chunk of the file.
    file_handle: Arc<std::fs::File>,
    file_path: Arc<PathBuf>,
    done_bytes: Arc<AtomicU64>,
    display_path: Arc<PathBuf>,
    file_size: u64,
    chunk: ManifestChunk,
    /// Further offsets in the same file that hold this exact chunk (same id).
    extra_offsets: Vec<u64>,
    /// Held for the lifetime of the future; caps global network concurrency.
    _permit: OwnedSemaphorePermit,
}

impl DownloadEngine {
    pub(crate) fn new(
        http: reqwest::Client,
        request: DownloadRequest,
        events: mpsc::Sender<ProgressEvent>,
        cancel: CancellationToken,
        server_override: Option<Arc<Vec<CdnServer>>>,
    ) -> Self {
        DownloadEngine {
            http,
            request,
            events,
            cancel,
            server_override,
            total_downloaded: Arc::new(AtomicU64::new(0)),
            total_uncompressed: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(crate) async fn run(mut self) -> Result<DownloadReport> {
        let started = Instant::now();
        let app_id = self.request.app_id;

        // 1. CDN servers: explicit override (tests / LAN caches) or Steam's public directory.
        if self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let servers = if let Some(servers) = &self.server_override {
            servers.as_ref().clone()
        } else {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(Error::Cancelled),
                res = directory::fetch_servers(&self.http) => res?,
            }
        };
        let client = CdnClient::new(self.http.clone(), servers, app_id)?;
        self.emit(ProgressEvent::ServerListLoaded {
            servers: client.server_count(),
        })
        .await;

        // 2. Output directory + state (offloaded to `spawn_blocking` so file locks and stale
        //    staging pruning never stall Tokio async worker threads).
        let output_dir = self.request.output_dir.clone();
        let (canonical_root, state, staging) = tokio::task::spawn_blocking(move || -> Result<_> {
            let root_path = util::long_path(&output_dir);
            std::fs::create_dir_all(root_path.as_ref()).map_err(Error::io_path(&output_dir))?;
            let canonical_root =
                std::fs::canonicalize(root_path.as_ref()).map_err(Error::io_path(&output_dir))?;
            let state = StateStore::load(&output_dir);
            let staging = state.create_run_staging()?;
            Ok((canonical_root, state, staging))
        })
        .await
        .map_err(|e| Error::TaskFailed(e.to_string()))??;
        let state = Arc::new(Mutex::new(state));

        // 3. Depots sequentially (as in DepotDownloader); parallelism happens within a depot.
        let depots = std::mem::take(&mut self.request.depots);
        let mut depot_reports = Vec::with_capacity(depots.len());
        let staging_path = staging.path().to_path_buf();

        let run_result: Result<()> = async {
            for spec in depots {
                if self.cancel.is_cancelled() {
                    return Err(Error::Cancelled);
                }

                match self
                    .download_depot(&client, &state, &canonical_root, &staging_path, spec)
                    .await
                {
                    Ok(outcome) => {
                        let state_for_commit = Arc::clone(&state);
                        let depot_id = outcome.depot_id;
                        let manifest_gid = outcome.manifest_gid;
                        let manifest_commit = outcome.manifest_commit;
                        let commit_res = tokio::task::spawn_blocking(move || -> Result<()> {
                            let manifest_bytes = manifest_commit.load_bytes()?;
                            let mut guard = state_for_commit
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.commit_depot(depot_id, manifest_gid, &manifest_bytes)
                        })
                        .await
                        .map_err(|e| Error::TaskFailed(e.to_string()))?;

                        let error = commit_res.err().map(|e| e.to_depot_error());

                        let report = DepotReport {
                            depot_id: Some(outcome.depot_id),
                            manifest_gid: Some(outcome.manifest_gid),
                            files: outcome.files,
                            bytes_total: outcome.bytes_total,
                            downloaded_bytes: outcome.downloaded_bytes,
                            error,
                        };
                        if let Some(error) = &report.error {
                            self.emit(ProgressEvent::DepotFailed {
                                depot_id: report.depot_id,
                                error: error.clone(),
                            })
                            .await;
                        } else {
                            self.emit(ProgressEvent::DepotCompleted {
                                depot_id: outcome.depot_id,
                                manifest_gid: outcome.manifest_gid,
                                downloaded_bytes: outcome.downloaded_bytes,
                            })
                            .await;
                        }
                        depot_reports.push(report);
                    }
                    Err(failure) => {
                        if matches!(failure.error, Error::Cancelled) || self.cancel.is_cancelled() {
                            return Err(Error::Cancelled);
                        }
                        let depot_err = failure.error.to_depot_error();
                        self.emit(ProgressEvent::DepotFailed {
                            depot_id: failure.depot_id,
                            error: depot_err.clone(),
                        })
                        .await;
                        depot_reports.push(DepotReport {
                            depot_id: failure.depot_id,
                            manifest_gid: failure.manifest_gid,
                            files: failure.files,
                            bytes_total: failure.bytes_total,
                            downloaded_bytes: failure.downloaded_bytes,
                            error: Some(depot_err),
                        });
                        // A failed depot never takes down its siblings.
                    }
                }
            }
            Ok(())
        }
        .await;

        // Clean up the staging directory off the async worker threads before returning.
        let _ = tokio::task::spawn_blocking(move || drop(staging)).await;

        run_result?;

        let report = DownloadReport {
            app_id,
            depots: depot_reports,
            downloaded_bytes: self.total_downloaded.load(Ordering::Relaxed),
            uncompressed_bytes: self.total_uncompressed.load(Ordering::Relaxed),
            duration: started.elapsed(),
        };
        self.emit_terminal(ProgressEvent::Finished {
            report: report.clone(),
        })
        .await;
        Ok(report)
    }

    async fn download_depot(
        &self,
        client: &CdnClient,
        state: &Arc<Mutex<StateStore>>,
        canonical_root: &Path,
        staging_dir: &Path,
        spec: DepotSpec,
    ) -> std::result::Result<DepotOutcome, DepotFailure> {
        let before_ids = |error: Error| DepotFailure {
            depot_id: None,
            manifest_gid: None,
            files: 0,
            bytes_total: 0,
            downloaded_bytes: 0,
            error,
        };

        // 1. Read, parse, and decrypt the manifest off the async worker threads.
        let (manifest_source, key) = (spec.manifest, spec.key);
        let state_for_setup = Arc::clone(state);
        let force_verify_all = self.request.verify_all;

        let setup_res = tokio::task::spawn_blocking(move || -> Result<_> {
            let (manifest_bytes, manifest_commit) = match manifest_source {
                ManifestSource::File(path) => {
                    let bytes = std::fs::read(&path).map_err(Error::io_path(&path))?;
                    (bytes, ManifestCommitSource::File(path))
                }
                ManifestSource::Bytes(bytes) => (bytes.clone(), ManifestCommitSource::Bytes(bytes)),
            };
            if manifest_bytes.is_empty() {
                return Err(Error::Manifest("manifest is empty".to_owned()));
            }
            let manifest = DepotManifest::from_bytes(&manifest_bytes)?;
            drop(manifest_bytes);
            Ok((manifest, manifest_commit, state_for_setup))
        })
        .await
        .map_err(|e| before_ids(Error::TaskFailed(e.to_string())))?
        .map_err(before_ids)?;

        let (mut manifest, manifest_commit, state_for_setup) = setup_res;
        let depot_id = manifest.depot_id();
        let manifest_gid = manifest.manifest_gid();

        self.emit(ProgressEvent::ManifestLoaded {
            depot_id,
            manifest_gid,
            creation_unix: manifest.creation_unix(),
        })
        .await;

        let depot_downloaded = Arc::new(AtomicU64::new(0));
        let mut files_total_known = 0usize;
        let mut bytes_total_known = 0u64;

        let result: Result<DepotOutcome> = async {
            if self.cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }

            // 2. Decrypt filenames + load & pre-match any previous-install manifest in one
            //    blocking step, then immediately drop `old_manifest` before starting downloads.
            let output_dir = self.request.output_dir.clone();
            let key_for_prep = key.clone();
            let prepared = tokio::task::spawn_blocking(move || -> Result<_> {
                if manifest.filenames_encrypted() {
                    manifest.decrypt_filenames_with(&key_for_prep)?;
                }

                let (installed_gid, old_cached) = {
                    let guard = state_for_setup
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let installed = guard.installed_gid(depot_id);
                    let cached = if installed == Some(manifest_gid) || force_verify_all {
                        None
                    } else {
                        guard.cached_manifest_bytes(depot_id)
                    };
                    (installed, cached)
                };

                let verify_all = force_verify_all || installed_gid == Some(manifest_gid);
                let mut old_by_rel: HashMap<PathBuf, ManifestFile> = if !verify_all
                    && let Some((gid, bytes)) = old_cached
                    && gid != manifest_gid
                    && let Ok(mut old) = DepotManifest::from_bytes(&bytes)
                    && old.decrypt_filenames_with(&key_for_prep).is_ok()
                {
                    old.into_files()
                        .into_iter()
                        .filter(|f| !f.is_directory() && !f.is_symlink())
                        .filter_map(|f| {
                            let rel = util::safe_relative_path(&f.path)?;
                            Some((rel, f))
                        })
                        .collect()
                } else {
                    HashMap::new()
                };

                // Separate directories, symlinks, and content files; validate paths up front.
                let mut manifest_dirs: HashSet<PathBuf> = HashSet::new();
                let mut symlinks: Vec<ManifestFile> = Vec::new();
                let mut prepared_files: Vec<PreparedFile> = Vec::new();

                for file in manifest.into_files() {
                    if file.is_directory() {
                        if let Some(rel) = util::safe_relative_path(&file.path) {
                            manifest_dirs.insert(rel);
                        }
                        continue;
                    }
                    if file.is_symlink() {
                        symlinks.push(file);
                        continue;
                    }
                    let rel = util::safe_relative_path(&file.path).ok_or_else(|| {
                        Error::Manifest(format!(
                            "unsafe or empty file path '{}' in manifest",
                            file.path
                        ))
                    })?;
                    let old_file = old_by_rel.remove(&rel);
                    let (old_entry_matches, old_chunks) = match old_file {
                        Some(old) => {
                            let matches = !verify_all
                                && old.size == file.size
                                && old.is_executable() == file.is_executable()
                                && old.sha_content.is_some()
                                && old.sha_content == file.sha_content;
                            let chunks = if matches { None } else { Some(old.chunks) };
                            (matches, chunks)
                        }
                        None => (false, None),
                    };
                    prepared_files.push(PreparedFile {
                        file,
                        rel,
                        old_entry_matches,
                        old_chunks,
                    });
                }
                drop(old_by_rel);

                // Create manifest directories in one batched blocking pass (checking for symlink
                // ancestors before creating).
                let mut sorted_dirs: Vec<&PathBuf> = manifest_dirs.iter().collect();
                sorted_dirs.sort_unstable();
                for rel_dir in sorted_dirs {
                    util::check_no_symlink_ancestors(&output_dir, rel_dir)?;
                    let full = output_dir.join(rel_dir);
                    let lp = util::long_path(&full);
                    if let Ok(meta) = std::fs::symlink_metadata(lp.as_ref())
                        && meta.file_type().is_symlink()
                    {
                        return Err(Error::Manifest(format!(
                            "refusing to traverse symlink directory '{}'",
                            full.display()
                        )));
                    }
                    std::fs::create_dir_all(lp.as_ref()).map_err(Error::io_path(&full))?;
                }

                Ok((verify_all, manifest_dirs, symlinks, prepared_files))
            })
            .await
            .map_err(|e| Error::TaskFailed(e.to_string()))??;

            let (verify_all, manifest_dirs, symlinks, prepared_files) = prepared;
            if self.cancel.is_cancelled() {
                return Err(Error::Cancelled);
            }

            let files_total = prepared_files.len();
            let bytes_total: u64 = prepared_files
                .iter()
                .map(|p| p.file.size)
                .fold(0u64, u64::saturating_add);
            files_total_known = files_total;
            bytes_total_known = bytes_total;

            self.emit(ProgressEvent::DepotStarted {
                depot_id,
                manifest_gid,
                files_total,
                bytes_total,
            })
            .await;

            // 3. Group any colliding resolved paths (exact or case-folded, e.g. on macOS APFS /
            //    Windows NTFS / Android FUSE / lossy NTFS sanitization) so colliding entries
            //    execute sequentially instead of racing on the same inode.
            let file_groups = group_colliding_files(prepared_files);

            // 4. Stream file groups lazily with bounded concurrency (instead of materializing
            //    50k futures upfront in `FuturesUnordered`).
            let copy_parallelism = self.request.max_downloads.min(COPY_PARALLELISM);
            let (io_parallelism, process_parallelism) =
                blocking_parallelism(available_cores(), self.request.max_downloads);
            let file_parallelism = self
                .request
                .max_downloads
                .saturating_mul(FILE_PARALLELISM_FACTOR)
                .clamp(FILE_PARALLELISM_MIN, FILE_PARALLELISM_MAX);

            let cipher = Arc::new(
                aes::Aes256Dec::new_from_slice(&key[..]).expect("32-byte key enforced by type"),
            );

            let ctx = DepotCtx {
                client,
                depot_id,
                cipher,
                staging_dir: staging_dir.to_path_buf(),
                output_dir: self.request.output_dir.clone(),
                verify_all,
                depot_cancel: self.cancel.child_token(),
                depot_bytes_completed: Arc::new(AtomicU64::new(0)),
                depot_downloaded: Arc::clone(&depot_downloaded),
                depot_bytes_total: bytes_total,
                downloads_sem: Arc::new(Semaphore::new(self.request.max_downloads)),
                copies_sem: Arc::new(Semaphore::new(copy_parallelism)),
                io_sem: Arc::new(Semaphore::new(io_parallelism)),
                process_sem: Arc::new(Semaphore::new(process_parallelism)),
                scratch_pool: Arc::new(chunk::ScratchPool::new()),
                verify_bufs: Arc::new(BufPool::new()),
                copy_bufs: Arc::new(BufPool::new()),
            };

            let depot_cancel = ctx.depot_cancel.clone();
            let run_cancel = self.cancel.clone();
            let mut tasks =
                futures_util::stream::iter(file_groups.into_iter().take_while(move |_| {
                    !depot_cancel.is_cancelled() && !run_cancel.is_cancelled()
                }))
                .map(|group| {
                    let ctx = &ctx;
                    async move {
                        for prepared in group {
                            self.execute_file(ctx, prepared).await?;
                        }
                        Ok::<(), Error>(())
                    }
                })
                .buffer_unordered(file_parallelism);

            let mut first_error: Option<Error> = None;
            while let Some(result) = tasks.next().await {
                if let Err(error) = result
                    && first_error.is_none()
                {
                    first_error = Some(error);
                    ctx.depot_cancel.cancel();
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }

            // 5. Symlinks (e.g. Linux `.so` version links, macOS `.framework` bundles).
            //    Validated against canonicalized `output_dir` and created sequentially after all
            //    content files settle.
            if !symlinks.is_empty() {
                let mut resolved_links: Vec<(PathBuf, PathBuf)> =
                    Vec::with_capacity(symlinks.len());
                for link in symlinks {
                    if self.cancel.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let Some(raw_target) = link.link_target.as_deref() else {
                        continue;
                    };
                    let rel = util::safe_relative_path(&link.path).ok_or_else(|| {
                        Error::Manifest(format!(
                            "unsafe or empty symlink path '{}' in manifest",
                            link.path
                        ))
                    })?;
                    let target = util::safe_symlink_target(&rel, raw_target).ok_or_else(|| {
                        Error::Manifest(format!(
                            "unsafe symlink target '{raw_target}' for '{}' in manifest",
                            link.path
                        ))
                    })?;
                    resolved_links.push((rel, target));
                }

                let output_dir = self.request.output_dir.clone();
                let canonical_root = canonical_root.to_path_buf();
                let cancel = self.cancel.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let symlink_map: HashMap<PathBuf, PathBuf> =
                        resolved_links.iter().cloned().collect();
                    for (rel, target) in resolved_links {
                        if cancel.is_cancelled() {
                            return Err(Error::Cancelled);
                        }
                        util::check_no_symlink_ancestors(&output_dir, &rel)?;
                        let final_path = output_dir.join(&rel);
                        let parent_dir = final_path.parent().unwrap_or(&output_dir);
                        let parent_lp = util::long_path(parent_dir);
                        std::fs::create_dir_all(parent_lp.as_ref())
                            .map_err(Error::io_path(parent_dir))?;
                        util::check_symlink_target_contained(&canonical_root, parent_dir, &target)?;

                        #[cfg(windows)]
                        let target_is_dir = symlink_resolves_to_dir(
                            &rel,
                            &target,
                            &manifest_dirs,
                            &symlink_map,
                            &output_dir,
                        );
                        #[cfg(not(windows))]
                        let target_is_dir = {
                            let _ = (&manifest_dirs, &symlink_map);
                            false
                        };
                        create_symlink(&final_path, &target, target_is_dir)?;
                    }
                    Ok(())
                })
                .await
                .map_err(|e| Error::TaskFailed(e.to_string()))??;
            }

            Ok(DepotOutcome {
                depot_id,
                manifest_gid,
                files: files_total,
                bytes_total,
                downloaded_bytes: depot_downloaded.load(Ordering::Relaxed),
                manifest_commit,
            })
        }
        .await;

        result.map_err(|error| DepotFailure {
            depot_id: Some(depot_id),
            manifest_gid: Some(manifest_gid),
            files: files_total_known,
            bytes_total: bytes_total_known,
            downloaded_bytes: depot_downloaded.load(Ordering::Relaxed),
            error,
        })
    }

    /// Plan + execute one content file of a depot.
    async fn execute_file(&self, ctx: &DepotCtx<'_>, prepared: PreparedFile) -> Result<()> {
        if ctx.depot_cancel.is_cancelled() || self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let PreparedFile {
            mut file,
            rel,
            old_entry_matches,
            old_chunks,
        } = prepared;

        let final_path = ctx.output_dir.join(&rel);
        let display_path = Arc::new(rel.clone());

        // Probe existing path with `symlink_metadata` (never follows symlinks!) and verify no
        // ancestor directory beneath `output_dir` is a symlink.
        let probe = {
            let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
            let output_dir = ctx.output_dir.clone();
            let rel_for_check = rel.clone();
            let probe_path = final_path.clone();
            tokio::task::spawn_blocking(move || -> Result<Option<(u64, bool)>> {
                let _permit = io_permit;
                util::check_no_symlink_ancestors(&output_dir, &rel_for_check)?;
                let lp = util::long_path(&probe_path);
                match std::fs::symlink_metadata(lp.as_ref()) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        // Never follow or overwrite through a symlink when a regular file is
                        // expected: unlink the symlink and download fresh.
                        remove_symlink_path(lp.as_ref(), &meta)
                            .map_err(Error::io_path(&probe_path))?;
                        Ok(None)
                    }
                    Ok(meta) if meta.is_file() => {
                        Ok(Some((meta.len(), meta.permissions().readonly())))
                    }
                    Ok(_) => Ok(None),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(Error::io_path(&probe_path)(e)),
                }
            })
            .await
            .map_err(|e| Error::TaskFailed(e.to_string()))??
        };

        let existing_len = probe.map(|(len, _)| len);
        let existing_readonly = probe.is_some_and(|(_, ro)| ro);

        let plan = if file.size == 0 {
            match existing_len {
                Some(0) => FilePlan {
                    skip: true,
                    ..FilePlan::default()
                },
                Some(_) => FilePlan::default(), // exists, wrong size -> finalize truncates
                None => FilePlan {
                    fresh: true,
                    ..FilePlan::default()
                },
            }
        } else if let Some(existing_len) = existing_len {
            // Fast path: previous install's manifest says this file has identical content &
            // exec bit and on-disk length agrees -> skip without reading disk.
            if old_entry_matches && existing_len == file.size {
                FilePlan {
                    skip: true,
                    ..FilePlan::default()
                }
            } else {
                self.emit(ProgressEvent::FileVerifying {
                    depot_id: ctx.depot_id,
                    path: (*display_path).clone(),
                })
                .await;

                let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
                let plan_input = PlanInput {
                    final_path: final_path.clone(),
                    size: file.size,
                    existing_len,
                    chunks: std::mem::take(&mut file.chunks),
                    old_chunks,
                    verify_all: ctx.verify_all,
                    cancel: ctx.depot_cancel.clone(),
                    verify_bufs: Arc::clone(&ctx.verify_bufs),
                };
                tokio::task::spawn_blocking(move || {
                    let _permit = io_permit;
                    plan_file(plan_input)
                })
                .await
                .map_err(|e| Error::TaskFailed(e.to_string()))??
            }
        } else {
            FilePlan {
                downloads: std::mem::take(&mut file.chunks),
                fresh: true,
                ..FilePlan::default()
            }
        };

        self.emit(ProgressEvent::FileStarted {
            depot_id: ctx.depot_id,
            path: (*display_path).clone(),
            size: file.size,
        })
        .await;

        if plan.skip {
            // Even when bytes are intact and skipped, ensure `+x` is applied on Unix executables.
            #[cfg(all(unix, not(target_os = "android")))]
            if file.is_executable() {
                let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
                let exec_path = final_path.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let _permit = io_permit;
                    set_executable_bit(&exec_path)
                })
                .await
                .map_err(|e| Error::TaskFailed(e.to_string()))??;
            }

            let prev = ctx
                .depot_bytes_completed
                .fetch_add(file.size, Ordering::Relaxed);
            self.emit(ProgressEvent::FileCompleted {
                depot_id: ctx.depot_id,
                path: (*display_path).clone(),
                depot_bytes_completed: prev.saturating_add(file.size),
                depot_bytes_total: ctx.depot_bytes_total,
            })
            .await;
            return Ok(());
        }

        if ctx.depot_cancel.is_cancelled() || self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let write_path = if plan.staging {
            ctx.staging_dir.join(staging_name(&rel))
        } else {
            final_path.clone()
        };
        let write_path_arc = Arc::new(write_path.clone());

        // Prepare the write target (blocking).
        let file_handle: Arc<std::fs::File> = {
            let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
            let write_path = write_path.clone();
            let fresh = plan.staging || plan.fresh;
            let clear_ro = !plan.staging && existing_readonly;
            let size = file.size;
            let opened = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
                let _permit = io_permit;
                let lp = util::long_path(&write_path);
                if clear_ro {
                    clear_readonly(lp.as_ref());
                }
                let open_once = |target: &Path| -> std::io::Result<std::fs::File> {
                    if fresh {
                        std::fs::File::create(target)
                    } else {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(target)
                    }
                };
                let file = match open_once(lp.as_ref()) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Some(parent) = write_path.parent() {
                            let parent_lp = util::long_path(parent);
                            std::fs::create_dir_all(parent_lp.as_ref())
                                .map_err(Error::io_path(parent))?;
                        }
                        open_once(lp.as_ref()).map_err(Error::io_path(&write_path))?
                    }
                    Err(e) => return Err(Error::io_path(&write_path)(e)),
                };
                // Avoid upfront `set_len(size)` on Android (exFAT/FAT32 shared storage lacks
                // sparse support and synchronously zero-fills multi-GB files, blocking cancel
                // and doubling flash wear). Finalize ensures the exact file size.
                #[cfg(not(target_os = "android"))]
                if fresh {
                    file.set_len(size).map_err(Error::io_path(&write_path))?;
                }
                #[cfg(target_os = "android")]
                let _ = size;
                Ok(file)
            })
            .await
            .map_err(|e| Error::TaskFailed(e.to_string()))??;
            Arc::new(opened)
        };

        let done_bytes = Arc::new(AtomicU64::new(plan.reused_bytes - plan.copy_bytes));

        // Copy reused chunks into staging (parallel, coalesced local IO, single open source
        // handle, pooled copy buffers, cancel-checked every stride, drained on error/cancel).
        let runs = coalesce_copy_runs(&plan.copies);
        if !runs.is_empty() {
            let source_file: Arc<std::fs::File> = {
                let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
                let src = final_path.clone();
                let opened = tokio::task::spawn_blocking(move || -> Result<std::fs::File> {
                    let _permit = io_permit;
                    let lp = util::long_path(&src);
                    std::fs::File::open(lp.as_ref()).map_err(Error::io_path(&src))
                })
                .await
                .map_err(|e| Error::TaskFailed(e.to_string()))??;
                Arc::new(opened)
            };

            let mut copy_jobs = FuturesUnordered::new();
            let mut copy_error: Option<Error> = None;

            for run in runs {
                if ctx.depot_cancel.is_cancelled() || self.cancel.is_cancelled() {
                    copy_error.get_or_insert(Error::Cancelled);
                    break;
                }
                let permit = match acquire_cancellable(&ctx.copies_sem, &ctx.depot_cancel).await {
                    Ok(permit) => permit,
                    Err(err) => {
                        copy_error.get_or_insert(err);
                        break;
                    }
                };
                let source = Arc::clone(&source_file);
                let source_path = final_path.clone();
                let handle = Arc::clone(&file_handle);
                let dst_path = Arc::clone(&write_path_arc);
                let done = Arc::clone(&done_bytes);
                let cancel = ctx.depot_cancel.clone();
                let copy_bufs = Arc::clone(&ctx.copy_bufs);
                copy_jobs.push(tokio::task::spawn_blocking(move || -> Result<()> {
                    let _permit = permit;
                    let mut guard = BufGuard::checkout(&copy_bufs);
                    let buf = guard.buf_mut();
                    let buf_target = run.len.min(COPY_STRIDE) as usize;
                    if buf.len() < buf_target {
                        buf.resize(buf_target, 0);
                    }
                    let mut remaining = run.len;
                    let mut src = run.source_offset;
                    let mut dst = run.dest_offset;
                    while remaining > 0 {
                        if cancel.is_cancelled() {
                            return Err(Error::Cancelled);
                        }
                        let stride = remaining.min(buf_target as u64) as usize;
                        fileio::read_at(&source, &mut buf[..stride], src)
                            .map_err(Error::io_path(&source_path))?;
                        fileio::write_at(&handle, &buf[..stride], dst)
                            .map_err(Error::io_path(dst_path.as_ref()))?;
                        src += stride as u64;
                        dst += stride as u64;
                        remaining -= stride as u64;
                    }
                    done.fetch_add(run.len, Ordering::Relaxed);
                    Ok(())
                }));
            }

            // Always drain every spawned blocking copy task so no detached thread outlives
            // `execute_file` or holds open handles into `staging_dir`.
            while let Some(result) = copy_jobs.next().await {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        if copy_error.is_none() {
                            copy_error = Some(err);
                            ctx.depot_cancel.cancel();
                        }
                    }
                    Err(join_err) => {
                        if copy_error.is_none() {
                            copy_error = Some(Error::TaskFailed(join_err.to_string()));
                            ctx.depot_cancel.cancel();
                        }
                    }
                }
            }
            if let Some(err) = copy_error {
                return Err(err);
            }
        }

        // Download the remaining chunks; drain all active chunk futures on error/cancel so no
        // blocking chunk write outlives `execute_file`.
        {
            let depot_cancel = ctx.depot_cancel.clone();
            let mut jobs = futures_util::stream::iter(
                dedup_downloads(plan.downloads)
                    .into_iter()
                    .take_while(move |_| !depot_cancel.is_cancelled()),
            )
            .map(|(chunk, extra_offsets)| {
                let sem = Arc::clone(&ctx.downloads_sem);
                let file_handle = Arc::clone(&file_handle);
                let file_path = Arc::clone(&write_path_arc);
                let done_bytes = Arc::clone(&done_bytes);
                let display_path = Arc::clone(&display_path);
                let file_size = file.size;
                async move {
                    if ctx.depot_cancel.is_cancelled() {
                        return Err(Error::Cancelled);
                    }
                    let permit = acquire_cancellable(&sem, &ctx.depot_cancel).await?;
                    self.download_chunk(
                        ctx,
                        ChunkJob {
                            file_handle,
                            file_path,
                            done_bytes,
                            display_path,
                            file_size,
                            chunk,
                            extra_offsets,
                            _permit: permit,
                        },
                    )
                    .await
                }
            })
            .buffer_unordered(self.request.max_downloads);

            let mut chunk_error: Option<Error> = None;
            while let Some(result) = jobs.next().await {
                if let Err(err) = result
                    && chunk_error.is_none()
                {
                    chunk_error = Some(err);
                    ctx.depot_cancel.cancel();
                }
            }
            if let Some(err) = chunk_error {
                return Err(err);
            }
        }

        if plan.staging && (ctx.depot_cancel.is_cancelled() || self.cancel.is_cancelled()) {
            return Err(Error::Cancelled);
        }

        // Finalize (blocking): ensure exact length, apply executable bits via open handle
        // (`fchmod`, before close/rename), sync staged file, and atomically swap staging.
        {
            let io_permit = acquire_cancellable(&ctx.io_sem, &ctx.depot_cancel).await?;
            let write_path = write_path.clone();
            let is_staging = plan.staging;
            let size = file.size;
            #[cfg(all(unix, not(target_os = "android")))]
            let exec = file.is_executable();
            let final_path = final_path.clone();
            let handle = file_handle;
            debug_assert_eq!(Arc::strong_count(&handle), 1);
            tokio::task::spawn_blocking(move || -> Result<()> {
                let _permit = io_permit;
                {
                    let meta = handle.metadata().map_err(Error::io_path(&write_path))?;
                    if meta.len() != size {
                        handle.set_len(size).map_err(Error::io_path(&write_path))?;
                    }
                }
                #[cfg(all(unix, not(target_os = "android")))]
                if exec {
                    set_executable_bit_handle(&handle, &write_path)?;
                }
                if is_staging {
                    let _ = handle.sync_data();
                }
                drop(handle); // close before rename (required on Windows)
                if is_staging {
                    rename_replacing(&write_path, &final_path)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| Error::TaskFailed(e.to_string()))??;
        }

        let prev = ctx
            .depot_bytes_completed
            .fetch_add(file.size, Ordering::Relaxed);
        self.emit(ProgressEvent::FileCompleted {
            depot_id: ctx.depot_id,
            path: (*display_path).clone(),
            depot_bytes_completed: prev.saturating_add(file.size),
            depot_bytes_total: ctx.depot_bytes_total,
        })
        .await;
        Ok(())
    }

    /// Fetch, decrypt, verify and write a single chunk.
    async fn download_chunk(&self, ctx: &DepotCtx<'_>, job: ChunkJob) -> Result<()> {
        let ChunkJob {
            file_handle,
            file_path,
            done_bytes,
            display_path,
            file_size,
            chunk,
            extra_offsets,
            _permit,
        } = job;

        if ctx.depot_cancel.is_cancelled() || self.cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }

        let chunk_hex = util::ChunkHex::from_id(&chunk.id);
        let chunk_id = chunk.id;
        let cipher = Arc::clone(&ctx.cipher);
        let len_uncompressed = chunk.len_uncompressed;
        let adler32 = chunk.adler32;
        let offsets = ChunkOffsets::from_parts(chunk.offset, extra_offsets);
        let copies = offsets.len() as u64;
        let process_sem = Arc::clone(&ctx.process_sem);
        let scratch_pool = Arc::clone(&ctx.scratch_pool);
        let depot_cancel = ctx.depot_cancel.clone();

        let process = |raw: bytes::Bytes| {
            let handle = Arc::clone(&file_handle);
            let file_path = Arc::clone(&file_path);
            let offsets = offsets.clone();
            let process_sem = Arc::clone(&process_sem);
            let scratch_pool = Arc::clone(&scratch_pool);
            let cipher = Arc::clone(&cipher);
            let depot_cancel = depot_cancel.clone();
            async move {
                let process_permit = acquire_cancellable(&process_sem, &depot_cancel)
                    .await
                    .map_err(|error| chunk::ChunkFailure {
                        kind: chunk::ChunkFailureKind::Local,
                        error,
                    })?;
                tokio::task::spawn_blocking(move || {
                    let _permit = process_permit;
                    chunk::process_chunk_at(
                        &scratch_pool,
                        &raw,
                        &cipher,
                        len_uncompressed,
                        adler32,
                        &chunk_id,
                        chunk_hex.as_str(),
                        &handle,
                        &file_path,
                        offsets.as_slice(),
                    )
                })
                .await
                .unwrap_or_else(|e| {
                    Err(chunk::ChunkFailure {
                        kind: chunk::ChunkFailureKind::Local,
                        error: Error::TaskFailed(e.to_string()),
                    })
                })
            }
        };

        let network_len = ctx
            .client
            .fetch_chunk(
                ctx.depot_id,
                chunk_hex.as_str(),
                chunk.len_compressed,
                &ctx.depot_cancel,
                process,
            )
            .await?;

        let written = u64::from(chunk.len_uncompressed).saturating_mul(copies);
        let downloaded = self
            .total_downloaded
            .fetch_add(network_len, Ordering::Relaxed)
            .saturating_add(network_len);
        let uncompressed = self
            .total_uncompressed
            .fetch_add(written, Ordering::Relaxed)
            .saturating_add(written);
        ctx.depot_downloaded
            .fetch_add(network_len, Ordering::Relaxed);
        let file_done = done_bytes
            .fetch_add(written, Ordering::Relaxed)
            .saturating_add(written);

        if !self.events.is_closed() && self.events.capacity() > 0 {
            self.emit_best_effort(ProgressEvent::ChunkCompleted {
                depot_id: ctx.depot_id,
                path: (*display_path).clone(),
                file_bytes_completed: file_done,
                file_size,
                downloaded_increment: network_len,
                uncompressed_increment: written,
                total_downloaded: downloaded,
                total_uncompressed: uncompressed,
            });
        }
        Ok(())
    }

    async fn emit(&self, event: ProgressEvent) {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {}
            _ = self.events.send(event) => {}
        }
    }

    async fn emit_terminal(&self, event: ProgressEvent) {
        if self.events.is_closed() {
            return;
        }
        // Never block forever on an abandoned full receiver after the download is already done.
        let _ = self.events.try_send(event);
    }

    fn emit_best_effort(&self, event: ProgressEvent) {
        let _ = self.events.try_send(event);
    }
}

async fn acquire_cancellable(
    sem: &Arc<Semaphore>,
    cancel: &CancellationToken,
) -> Result<OwnedSemaphorePermit> {
    if cancel.is_cancelled() {
        return Err(Error::Cancelled);
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::Cancelled),
        res = Arc::clone(sem).acquire_owned() => {
            res.map_err(|e| Error::TaskFailed(e.to_string()))
        }
    }
}

/// Group files that map to the same case-folded path so colliding entries execute sequentially
/// (preventing concurrent inode races on Windows NTFS, macOS APFS, Android FUSE/exFAT, and
/// lossy NTFS sanitization). Non-colliding files each get a single-element group and run fully
/// in parallel.
fn group_colliding_files(files: Vec<PreparedFile>) -> Vec<Vec<PreparedFile>> {
    let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(files.len());
    let mut groups: Vec<Vec<PreparedFile>> = Vec::with_capacity(files.len());
    for item in files {
        let key = item.rel.to_string_lossy().to_lowercase();
        if let Some(&idx) = index_by_key.get(&key) {
            groups[idx].push(item);
        } else {
            index_by_key.insert(key, groups.len());
            groups.push(vec![item]);
        }
    }
    groups
}

/// Compact representation of chunk indices in `plan_reuse_from_old` (avoids per-chunk heap
/// `Vec` allocation for the 99% of chunks that appear once in a file).
enum ChunkIndices {
    One(usize),
    Many(Vec<usize>),
}

impl ChunkIndices {
    fn push(&mut self, index: usize) {
        match self {
            ChunkIndices::One(first) => {
                let f = *first;
                *self = ChunkIndices::Many(vec![f, index]);
            }
            ChunkIndices::Many(list) => list.push(index),
        }
    }

    fn as_slice(&self) -> &[usize] {
        match self {
            ChunkIndices::One(idx) => std::slice::from_ref(idx),
            ChunkIndices::Many(list) => list,
        }
    }
}

/// Everything [`plan_file`] needs; owned so it can move into `spawn_blocking`.
struct PlanInput {
    final_path: PathBuf,
    size: u64,
    existing_len: u64,
    /// Moved in from the file entry; the plan hands the survivors on to the downloader.
    chunks: Vec<ManifestChunk>,
    old_chunks: Option<Vec<ManifestChunk>>,
    verify_all: bool,
    cancel: CancellationToken,
    verify_bufs: Arc<BufPool>,
}

/// Decide, for an existing non-empty file that needs verification, which chunks can be reused
/// from disk and which must be downloaded.
fn plan_file(input: PlanInput) -> Result<FilePlan> {
    let PlanInput {
        final_path,
        size,
        existing_len,
        chunks,
        old_chunks,
        verify_all,
        cancel,
        verify_bufs,
    } = input;

    if !verify_all
        && let Some(old_chunks) = &old_chunks
        && !old_chunks.is_empty()
    {
        return plan_reuse_from_old(
            &final_path,
            size,
            chunks,
            old_chunks,
            existing_len,
            &cancel,
            &verify_bufs,
        );
    }

    plan_verify_in_place(
        &final_path,
        size,
        chunks,
        existing_len,
        &cancel,
        &verify_bufs,
    )
}

fn plan_reuse_from_old(
    final_path: &Path,
    size: u64,
    chunks: Vec<ManifestChunk>,
    old_chunks: &[ManifestChunk],
    existing_len: u64,
    cancel: &CancellationToken,
    verify_bufs: &BufPool,
) -> Result<FilePlan> {
    let mut new_by_id: HashMap<[u8; 20], ChunkIndices> = HashMap::with_capacity(chunks.len());
    for (index, chunk) in chunks.iter().enumerate() {
        new_by_id
            .entry(chunk.id)
            .and_modify(|e| e.push(index))
            .or_insert(ChunkIndices::One(index));
    }

    let mut covered = vec![false; chunks.len()];
    let mut copies: Vec<CopyOp> = Vec::new();
    // Remember verified on-disk source offsets per chunk id so a second pass can cover moved
    // repeated occurrences only after same-offset chunks have had first priority.
    let mut verified_fallback: Vec<(usize, u64)> = Vec::new();

    let lp = util::long_path(final_path);
    let Ok(source) = std::fs::File::open(lp.as_ref()) else {
        return Ok(FilePlan {
            downloads: chunks,
            fresh: true,
            ..FilePlan::default()
        });
    };

    let mut guard = BufGuard::checkout(verify_bufs);
    let buf = guard.buf_mut();

    for old_chunk in old_chunks {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let Some(indices) = new_by_id.get(&old_chunk.id) else {
            continue;
        };
        let need = old_chunk.len_uncompressed as usize;
        if need == 0 {
            continue;
        }
        let Some(end) = old_chunk
            .offset
            .checked_add(u64::from(old_chunk.len_uncompressed))
        else {
            continue;
        };
        if end > existing_len {
            continue;
        }
        // Only bother reading if at least one matching-shape uncovered new chunk wants this id.
        let any_wanted = indices.as_slice().iter().any(|&idx| {
            !covered[idx]
                && chunks[idx].len_uncompressed == old_chunk.len_uncompressed
                && chunks[idx].adler32 == old_chunk.adler32
        });
        if !any_wanted {
            continue;
        }
        // Monotonic grow avoids zero-filling every chunk before `pread` overwrites it.
        if buf.len() < need {
            buf.resize(need, 0);
        }
        if fileio::read_at(&source, &mut buf[..need], old_chunk.offset).is_err() {
            continue;
        }
        if util::adler32_seed0(&buf[..need]) != old_chunk.adler32 {
            continue;
        }

        // First prefer exact same-offset matches (prevents repeated chunks at unchanged offsets
        // from needlessly triggering a full staging rebuild).
        let mut matched_same_offset = false;
        for &index in indices.as_slice() {
            if !covered[index]
                && chunks[index].offset == old_chunk.offset
                && chunks[index].len_uncompressed == old_chunk.len_uncompressed
                && chunks[index].adler32 == old_chunk.adler32
            {
                copies.push(CopyOp {
                    source_offset: old_chunk.offset,
                    dest_offset: chunks[index].offset,
                    len: chunks[index].len_uncompressed,
                });
                covered[index] = true;
                matched_same_offset = true;
            }
        }
        // Record this verified source offset for any remaining (moved) occurrences of the id.
        for &index in indices.as_slice() {
            if !covered[index]
                && chunks[index].len_uncompressed == old_chunk.len_uncompressed
                && chunks[index].adler32 == old_chunk.adler32
            {
                verified_fallback.push((index, old_chunk.offset));
            }
        }
        if !matched_same_offset && indices.as_slice().len() == 1 {
            let only = indices.as_slice()[0];
            if !covered[only]
                && chunks[only].len_uncompressed == old_chunk.len_uncompressed
                && chunks[only].adler32 == old_chunk.adler32
            {
                copies.push(CopyOp {
                    source_offset: old_chunk.offset,
                    dest_offset: chunks[only].offset,
                    len: chunks[only].len_uncompressed,
                });
                covered[only] = true;
            }
        }
    }

    // Cover any remaining moved occurrences using already-verified source offsets.
    for (index, src_offset) in verified_fallback {
        if !covered[index] {
            copies.push(CopyOp {
                source_offset: src_offset,
                dest_offset: chunks[index].offset,
                len: chunks[index].len_uncompressed,
            });
            covered[index] = true;
        }
    }

    // Uncovered chunks are the download set; compact in place.
    let mut downloads = chunks;
    let mut write = 0usize;
    #[allow(clippy::needless_range_loop)]
    for read in 0..downloads.len() {
        if !covered[read] {
            downloads.swap(write, read);
            write += 1;
        }
    }
    downloads.truncate(write);

    let copy_bytes: u64 = copies
        .iter()
        .map(|op| u64::from(op.len))
        .fold(0u64, u64::saturating_add);

    // Every chunk already intact in place and file size matches: skip opening for write!
    if downloads.is_empty()
        && existing_len == size
        && copies.iter().all(|op| op.source_offset == op.dest_offset)
    {
        return Ok(FilePlan {
            reused_bytes: copy_bytes,
            skip: true,
            ..FilePlan::default()
        });
    }

    // Only patch in place when at least one chunk was actually reused at its same offset;
    // zero-reuse updates rebuild cleanly through staging so a cancelled update never leaves
    // a corrupted half-v1/half-v2 file on disk.
    if !copies.is_empty() && copies.iter().all(|op| op.source_offset == op.dest_offset) {
        return Ok(FilePlan {
            downloads,
            reused_bytes: copy_bytes,
            copy_bytes: 0,
            ..FilePlan::default()
        });
    }

    // Staging path: sort by destination offset so `coalesce_copy_runs` merges contiguous runs.
    copies.sort_unstable_by_key(|op| (op.dest_offset, op.source_offset));

    Ok(FilePlan {
        downloads,
        copies,
        reused_bytes: copy_bytes,
        copy_bytes,
        staging: true,
        ..FilePlan::default()
    })
}

fn plan_verify_in_place(
    final_path: &Path,
    size: u64,
    chunks: Vec<ManifestChunk>,
    existing_len: u64,
    cancel: &CancellationToken,
    verify_bufs: &BufPool,
) -> Result<FilePlan> {
    let mut chunks = chunks;
    let mut reused_bytes = 0u64;

    let lp = util::long_path(final_path);
    let source = std::fs::File::open(lp.as_ref()).ok();
    let mut guard = BufGuard::checkout(verify_bufs);
    let buf = guard.buf_mut();

    let mut write = 0usize;
    #[allow(clippy::needless_range_loop)]
    for read in 0..chunks.len() {
        if cancel.is_cancelled() {
            return Err(Error::Cancelled);
        }
        let need = chunks[read].len_uncompressed as usize;
        let readable = chunks[read]
            .offset
            .checked_add(u64::from(chunks[read].len_uncompressed))
            .is_some_and(|end| end <= existing_len);
        let ok = if let (Some(source), true) = (&source, readable) {
            if buf.len() < need {
                buf.resize(need, 0);
            }
            fileio::read_at(source, &mut buf[..need], chunks[read].offset).is_ok()
                && util::adler32_seed0(&buf[..need]) == chunks[read].adler32
        } else {
            false
        };
        if ok {
            reused_bytes = reused_bytes.saturating_add(u64::from(chunks[read].len_uncompressed));
        } else {
            chunks.swap(write, read);
            write += 1;
        }
    }
    chunks.truncate(write);

    // Every chunk verified intact and exact file length matches -> skip opening for write
    // (critical for read-only files and avoids unnecessary write handles/AV scans).
    let skip = chunks.is_empty() && existing_len == size;

    Ok(FilePlan {
        downloads: chunks,
        reused_bytes,
        copy_bytes: 0,
        skip,
        ..FilePlan::default()
    })
}

/// Atomically replace `final_path` with `write_path` (no destructive pre-`remove_file`).
///
/// Clears Windows read-only attributes on `final_path` if needed, and falls back to copying
/// through a sibling temp file when `write_path` and `final_path` live on different mounts
/// (`EXDEV` / `ErrorKind::CrossesDevices`).
fn rename_replacing(write_path: &Path, final_path: &Path) -> Result<()> {
    let src_lp = util::long_path(write_path);
    let dst_lp = util::long_path(final_path);

    match std::fs::rename(src_lp.as_ref(), dst_lp.as_ref()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            clear_readonly(dst_lp.as_ref());
            std::fs::rename(src_lp.as_ref(), dst_lp.as_ref()).map_err(Error::io_path(final_path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
            copy_and_atomic_replace(write_path, final_path)
        }
        Err(e) => Err(Error::io_path(final_path)(e)),
    }
}

fn copy_and_atomic_replace(write_path: &Path, final_path: &Path) -> Result<()> {
    let parent = final_path.parent().unwrap_or_else(|| Path::new("."));
    let base = final_path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("staged"));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut sibling_name = base;
    sibling_name.push(format!(".{}.{nanos:x}.tmp", std::process::id()));
    let sibling_tmp = parent.join(sibling_name);

    let src_lp = util::long_path(write_path);
    let tmp_lp = util::long_path(&sibling_tmp);
    let dst_lp = util::long_path(final_path);

    let mut src = std::fs::File::open(src_lp.as_ref()).map_err(Error::io_path(write_path))?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_lp.as_ref())
        .map_err(Error::io_path(&sibling_tmp))?;

    if let Err(err) = std::io::copy(&mut src, &mut dst)
        .and_then(|_| dst.flush())
        .and_then(|()| dst.sync_all())
    {
        drop(dst);
        let _ = std::fs::remove_file(tmp_lp.as_ref());
        return Err(Error::io_path(&sibling_tmp)(err));
    }
    #[cfg(unix)]
    if let Ok(meta) = src.metadata() {
        let _ = dst.set_permissions(meta.permissions());
    }
    drop(dst);
    drop(src);

    clear_readonly(dst_lp.as_ref());
    if let Err(err) = std::fs::rename(tmp_lp.as_ref(), dst_lp.as_ref()) {
        let _ = std::fs::remove_file(tmp_lp.as_ref());
        return Err(Error::io_path(final_path)(err));
    }
    let _ = std::fs::remove_file(src_lp.as_ref());
    Ok(())
}

#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.permissions().readonly()
    {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
}

fn remove_symlink_path(path: &Path, meta: &std::fs::Metadata) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if meta.file_type().is_symlink_dir() {
            return std::fs::remove_dir(path);
        }
    }
    let _ = meta;
    std::fs::remove_file(path)
}

#[cfg(windows)]
fn symlink_resolves_to_dir(
    link_rel: &Path,
    target: &Path,
    manifest_dirs: &HashSet<PathBuf>,
    symlink_map: &HashMap<PathBuf, PathBuf>,
    output_dir: &Path,
) -> bool {
    let mut cur_rel = link_rel.to_path_buf();
    let mut cur_target = target.to_path_buf();
    for _ in 0..16 {
        let mut resolved = cur_rel.parent().map(Path::to_path_buf).unwrap_or_default();
        for comp in cur_target.components() {
            match comp {
                std::path::Component::ParentDir => {
                    resolved.pop();
                }
                std::path::Component::Normal(seg) => resolved.push(seg),
                _ => {}
            }
        }
        if manifest_dirs.contains(&resolved) {
            return true;
        }
        if let Some(next_target) = symlink_map.get(&resolved) {
            cur_rel = resolved;
            cur_target = next_target.clone();
            continue;
        }
        return output_dir.join(&resolved).is_dir();
    }
    false
}

/// Create (or update) a symlink at `final_path` pointing to `target`.
fn create_symlink(final_path: &Path, target: &Path, target_is_dir: bool) -> Result<()> {
    let lp = util::long_path(final_path);
    if let Some(parent) = final_path.parent() {
        let parent_lp = util::long_path(parent);
        std::fs::create_dir_all(parent_lp.as_ref()).map_err(Error::io_path(parent))?;
    }

    if let Ok(meta) = std::fs::symlink_metadata(lp.as_ref()) {
        if meta.file_type().is_symlink() {
            if std::fs::read_link(lp.as_ref()).ok().as_deref() == Some(target) {
                return Ok(());
            }
            remove_symlink_path(lp.as_ref(), &meta).map_err(Error::io_path(final_path))?;
        } else if meta.is_file() {
            clear_readonly(lp.as_ref());
            std::fs::remove_file(lp.as_ref()).map_err(Error::io_path(final_path))?;
        }
    }

    #[cfg(unix)]
    let res = {
        let _ = target_is_dir;
        std::os::unix::fs::symlink(target, lp.as_ref())
    };

    #[cfg(windows)]
    let res = if target_is_dir {
        std::os::windows::fs::symlink_dir(target, lp.as_ref())
    } else {
        std::os::windows::fs::symlink_file(target, lp.as_ref())
    };

    match res {
        Ok(()) => Ok(()),
        Err(e) if is_tolerated_symlink_error(&e) => Ok(()),
        Err(e) => Err(Error::io_path(final_path)(e)),
    }
}

fn is_tolerated_symlink_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
    ) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(1) | Some(1314)) {
        // 1 = ERROR_INVALID_FUNCTION (FAT32/exFAT); 1314 = ERROR_PRIVILEGE_NOT_HELD.
        return true;
    }
    false
}

/// Apply POSIX executable bits on an already-open file handle (`fchmod`), masking `+x` to
/// existing read bits so process `umask` restrictions (e.g. `0o600` -> `0o700`) are respected
/// and path-based TOCTOU symlink races are avoided.
#[cfg(all(unix, not(target_os = "android")))]
fn set_executable_bit_handle(handle: &std::fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = handle.metadata().map_err(Error::io_path(path))?;
    let mut perms = meta.permissions();
    let mode = perms.mode();
    let exec_bits = (mode & 0o444) >> 2;
    perms.set_mode(mode | exec_bits);
    match handle.set_permissions(perms) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(Error::io_path(path)(e)),
    }
}

/// Apply POSIX executable bits on an existing regular file path (for skipped/intact files),
/// respecting `umask` (`+x` only where `+r` is set).
#[cfg(all(unix, not(target_os = "android")))]
fn set_executable_bit(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path).map_err(Error::io_path(path))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let mut perms = meta.permissions();
    let mode = perms.mode();
    let exec_bits = (mode & 0o444) >> 2;
    if mode & exec_bits == exec_bits {
        return Ok(());
    }
    perms.set_mode(mode | exec_bits);
    match std::fs::set_permissions(path, perms) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(Error::io_path(path)(e)),
    }
}

/// Flat, collision-free staging file name for a manifest-relative path.
fn staging_name(rel: &Path) -> PathBuf {
    PathBuf::from(format!(
        "{}.tmp",
        util::to_hex_lower(&util::sha1(rel.to_string_lossy().as_bytes()))
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! End-to-end tests against a fake CDN ([`wiremock`]): fresh download, Steam-style verify
    //! re-run, chunk-reuse update, per-depot failure isolation, and cancellation. No Steam
    //! connectivity involved - the wire format is byte-identical to the real CDN's.

    use super::*;
    use std::time::Duration;

    use prost::Message;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::cdn::chunk::tests::{PackMode, pack_chunk};
    use crate::manifest::parse::tests::TEST_DEPOT_KEY;

    const APP_ID: u32 = 480;
    const DEPOT_ID: u32 = 481;
    const CHUNK_SIZE: usize = 128 * 1024;

    /// The fixture key as the API receives it: a 64-character hex string.
    fn test_key_hex() -> String {
        util::to_hex_lower(&TEST_DEPOT_KEY)
    }

    // ── fixture construction ─────────────────────────────────────────────────

    /// Steam's chunk encryption + compression, as served by the CDN (see [`crate::cdn::chunk`]).
    fn served_chunk(
        content: &[u8],
    ) -> (
        steam_protobuf_rs::content_manifest_payload::file_mapping::ChunkData,
        Vec<u8>,
    ) {
        use steam_protobuf_rs::content_manifest_payload::file_mapping::ChunkData;
        let body = pack_chunk(content, &TEST_DEPOT_KEY, PackMode::Zstd);
        let chunk = ChunkData {
            sha: Some(util::sha1(content).to_vec()),
            crc: Some(util::adler32_seed0(content)),
            offset: Some(0),
            cb_original: Some(content.len() as u32),
            cb_compressed: Some(body.len() as u32),
        };
        (chunk, body)
    }

    fn chunks_with_offsets(
        content: &[u8],
    ) -> Vec<(
        steam_protobuf_rs::content_manifest_payload::file_mapping::ChunkData,
        Vec<u8>,
    )> {
        let mut offset = 0u64;
        content
            .chunks(CHUNK_SIZE)
            .map(|slice| {
                let (mut chunk, body) = served_chunk(slice);
                chunk.offset = Some(offset);
                offset += u64::from(chunk.cb_original.expect("cb_original"));
                (chunk, body)
            })
            .collect()
    }

    fn build_manifest(depot_id: u32, gid: u64, files: &[(&str, Vec<u8>, u32)]) -> Vec<u8> {
        build_manifest_with_symlinks(depot_id, gid, files, &[])
    }

    fn build_manifest_with_symlinks(
        depot_id: u32,
        gid: u64,
        files: &[(&str, Vec<u8>, u32)],
        symlinks: &[(&str, &str)],
    ) -> Vec<u8> {
        use crate::manifest::parse::{EOF_MAGIC, METADATA_MAGIC, PAYLOAD_MAGIC, SIGNATURE_MAGIC};
        use steam_protobuf_rs::content_manifest_payload::FileMapping;
        use steam_protobuf_rs::{
            ContentManifestMetadata, ContentManifestPayload, ContentManifestSignature,
        };

        let mut mappings = Vec::new();
        for (name, content, flags) in files {
            let (chunks, size) = if content.is_empty() {
                (Vec::new(), 0)
            } else {
                let pairs = chunks_with_offsets(content);
                let size = pairs
                    .iter()
                    .map(|(c, _)| u64::from(c.cb_original.expect("cb_original")))
                    .sum();
                (pairs.into_iter().map(|(c, _)| c).collect(), size)
            };
            mappings.push(FileMapping {
                filename: Some((*name).to_owned()),
                size: Some(size),
                flags: Some(*flags),
                sha_filename: Some(vec![0; 20]),
                sha_content: Some(util::sha1(content).to_vec()),
                chunks,
                linktarget: None,
            });
        }
        for (name, target) in symlinks {
            mappings.push(FileMapping {
                filename: Some((*name).to_owned()),
                size: Some(0),
                flags: Some(crate::manifest::flags::SYMLINK),
                sha_filename: Some(vec![0; 20]),
                sha_content: None,
                chunks: Vec::new(),
                linktarget: Some((*target).to_owned()),
            });
        }

        let payload = ContentManifestPayload { mappings };
        let metadata = ContentManifestMetadata {
            depot_id: Some(depot_id),
            gid_manifest: Some(gid),
            creation_time: Some(1_700_000_000),
            filenames_encrypted: Some(false),
            cb_disk_original: None,
            cb_disk_compressed: None,
            unique_chunks: None,
            crc_encrypted: None,
            crc_clear: None,
        };
        let signature = ContentManifestSignature {
            signature: Some(vec![9; 8]),
        };

        let mut out = Vec::new();
        let payload_bytes = payload.encode_to_vec();
        let metadata_bytes = metadata.encode_to_vec();
        let signature_bytes = signature.encode_to_vec();
        for (magic, bytes) in [
            (PAYLOAD_MAGIC, &payload_bytes),
            (METADATA_MAGIC, &metadata_bytes),
            (SIGNATURE_MAGIC, &signature_bytes),
        ] {
            out.extend_from_slice(&magic.to_le_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&EOF_MAGIC.to_le_bytes());
        out
    }

    /// Write the manifest bytes to a real file (the public API is path-based) and download it.
    async fn run_download(
        out: &Path,
        manifest: Vec<u8>,
        key_hex: &str,
        server_addr: String,
    ) -> DownloadReport {
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![CdnServer::http(&server_addr).expect("address")])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, key_hex)])
            .output_dir(out)
            .build()
            .expect("request");
        let mut handle = downloader.download(request);
        while let Some(event) = handle.events().recv().await {
            if matches!(event, ProgressEvent::Finished { .. }) {
                break;
            }
        }
        handle.join().await.expect("join")
    }

    async fn mount_chunks(
        server: &MockServer,
        depot_id: u32,
        served: &[(
            steam_protobuf_rs::content_manifest_payload::file_mapping::ChunkData,
            Vec<u8>,
        )],
    ) {
        for (chunk, body) in served {
            let hex = util::to_hex_lower(chunk.sha.as_ref().expect("sha"));
            Mock::given(method("GET"))
                .and(path(format!("/depot/{depot_id}/chunk/{hex}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
                .mount(server)
                .await;
        }
    }

    // ── tests ────────────────────────────────────────────────────────────────

    /// Download through an explicit, ordered server list.
    async fn run_download_servers(
        out: &Path,
        manifest: Vec<u8>,
        key_hex: &str,
        servers: &[&MockServer],
    ) -> DownloadReport {
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(
                servers
                    .iter()
                    .map(|s| CdnServer::http(&s.address().to_string()).expect("address"))
                    .collect::<Vec<_>>(),
            )
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, key_hex)])
            .output_dir(out)
            .build()
            .expect("request");
        let mut handle = downloader.download(request);
        while let Some(event) = handle.events().recv().await {
            if matches!(event, ProgressEvent::Finished { .. }) {
                break;
            }
        }
        handle.join().await.expect("join")
    }

    /// A server that returns a corrupt chunk (right length, bad content) no longer fails the
    /// depot: the chunk is retried on the next server.
    #[tokio::test]
    async fn corrupt_chunk_is_retried_on_next_server() {
        let content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 173) as u8).collect();
        let manifest = build_manifest(DEPOT_ID, 3400, &[("one.bin", content.clone(), 0)]);
        let served = chunks_with_offsets(&content);
        let (chunk, good_body) = served[0].clone();

        // Same length, one flipped byte mid-ciphertext: decrypts (padding intact) to garbage.
        let mut bad_body = good_body.clone();
        let mid = bad_body.len() / 2;
        bad_body[mid] ^= 0xFF;

        let bad = MockServer::start().await;
        mount_chunks(&bad, DEPOT_ID, &[(chunk.clone(), bad_body)]).await;
        let good = MockServer::start().await;
        mount_chunks(&good, DEPOT_ID, &[(chunk, good_body)]).await;

        let out = tempfile::tempdir().expect("tempdir");
        // One chunk → the round-robin cursor starts at the first (bad) server.
        let report =
            run_download_servers(out.path(), manifest, &test_key_hex(), &[&bad, &good]).await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            bad.received_requests().await.expect("recording").len(),
            1,
            "the bad server was tried first"
        );
        assert_eq!(
            std::fs::read(out.path().join("one.bin")).expect("one.bin"),
            content
        );
    }

    /// A wrong depot key is not "rotated away" across every server: one extra server is
    /// tried (a corrupted last block looks identical), then the depot fails.
    #[tokio::test]
    async fn wrong_key_stops_after_two_servers() {
        let content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 151) as u8).collect();
        let manifest = build_manifest(DEPOT_ID, 3500, &[("one.bin", content.clone(), 0)]);
        let served = chunks_with_offsets(&content);

        let mut servers = Vec::new();
        for _ in 0..4 {
            let server = MockServer::start().await;
            mount_chunks(&server, DEPOT_ID, &served).await;
            servers.push(server);
        }
        let refs: Vec<&MockServer> = servers.iter().collect();

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download_servers(out.path(), manifest, &"ab".repeat(32), &refs).await;
        assert!(!report.is_ok(), "a wrong key must fail the depot");

        let mut requests = 0;
        for server in &servers {
            requests += server.received_requests().await.expect("recording").len();
        }
        assert_eq!(
            requests, 2,
            "wrong key: exactly one retry, not a full rotation"
        );
    }

    /// Regression: a file with more chunks than `max_downloads` used to deadlock - permits
    /// were taken up front and parked inside futures that were not polled until every chunk
    /// had a permit.
    #[tokio::test]
    async fn file_with_more_chunks_than_max_downloads_completes() {
        let server = MockServer::start().await;
        let content: Vec<u8> = (0..20 * CHUNK_SIZE + 77).map(|i| (i % 241) as u8).collect();
        let v1 = build_manifest(DEPOT_ID, 3000, &[("big.bin", content.clone(), 0)]);
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let key = test_key_hex();
        let report = tokio::time::timeout(
            Duration::from_secs(30),
            run_download(out.path(), v1, &key, server.address().to_string()),
        )
        .await
        .expect("download must not deadlock");
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            std::fs::read(out.path().join("big.bin")).expect("big.bin"),
            content
        );
    }

    /// Many files at once stay under the bounded file concurrency and all complete.
    #[tokio::test]
    async fn many_files_complete_under_bounded_file_concurrency() {
        let server = MockServer::start().await;
        let files: Vec<(String, Vec<u8>)> = (0..FILE_PARALLELISM_MAX + 50)
            .map(|n| {
                let content: Vec<u8> = (0..1024 + n).map(|i| ((i * 7 + n) % 253) as u8).collect();
                (format!("data/file_{n}.bin"), content)
            })
            .collect();
        let entries: Vec<(&str, Vec<u8>, u32)> = files
            .iter()
            .map(|(name, content)| (name.as_str(), content.clone(), 0))
            .collect();
        let manifest = build_manifest(DEPOT_ID, 3100, &entries);
        for (_, content) in &files {
            mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(content)).await;
        }

        let out = tempfile::tempdir().expect("tempdir");
        let key = test_key_hex();
        let report = tokio::time::timeout(
            Duration::from_secs(60),
            run_download(out.path(), manifest, &key, server.address().to_string()),
        )
        .await
        .expect("download must finish");
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        for (name, content) in &files {
            assert_eq!(
                &std::fs::read(out.path().join(name)).expect("file"),
                content
            );
        }
    }

    /// A chunk repeated inside one file is fetched from the CDN exactly once and written to
    /// every offset that holds it.
    #[tokio::test]
    async fn repeated_chunk_in_file_is_fetched_once() {
        let server = MockServer::start().await;
        let block: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 97) as u8).collect();
        let other: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 89) as u8).collect();
        let mut content = block.clone();
        content.extend_from_slice(&other);
        content.extend_from_slice(&block);
        content.extend_from_slice(&block);
        let v1 = build_manifest(DEPOT_ID, 3200, &[("dup.bin", content.clone(), 0)]);

        let (block_chunk, block_body) = served_chunk(&block);
        Mock::given(method("GET"))
            .and(path(format!(
                "/depot/{DEPOT_ID}/chunk/{}",
                util::to_hex_lower(block_chunk.sha.as_ref().expect("sha"))
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(block_body))
            .expect(1)
            .mount(&server)
            .await;
        let (other_chunk, other_body) = served_chunk(&other);
        mount_chunks(&server, DEPOT_ID, &[(other_chunk, other_body)]).await;

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(report.uncompressed_bytes, content.len() as u64);
        assert_eq!(
            std::fs::read(out.path().join("dup.bin")).expect("dup.bin"),
            content
        );
        server.verify().await;
    }

    /// An update whose reused chunks all keep their offsets is patched in place: no staging
    /// rebuild (same inode), only the changed chunk crosses the network.
    #[cfg(unix)]
    #[tokio::test]
    async fn offset_preserving_update_patches_in_place() {
        use std::os::unix::fs::MetadataExt;

        let server1 = MockServer::start().await;
        let v1_content: Vec<u8> = (0..4 * CHUNK_SIZE).map(|i| (i % 211) as u8).collect();
        let v1 = build_manifest(DEPOT_ID, 3300, &[("pak.bin", v1_content.clone(), 0)]);
        mount_chunks(&server1, DEPOT_ID, &chunks_with_offsets(&v1_content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server1.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        let inode_before = std::fs::metadata(out.path().join("pak.bin"))
            .expect("pak.bin")
            .ino();

        // v2: third chunk changed in place, plus a shorter tail (truncation).
        let mut v2_content = v1_content.clone();
        for byte in &mut v2_content[2 * CHUNK_SIZE..3 * CHUNK_SIZE] {
            *byte = byte.wrapping_add(1);
        }
        v2_content.truncate(3 * CHUNK_SIZE + 1000);
        let v2 = build_manifest(DEPOT_ID, 3301, &[("pak.bin", v2_content.clone(), 0)]);

        let server2 = MockServer::start().await;
        let v2_chunks = chunks_with_offsets(&v2_content);
        // Only the changed chunk and the new short tail are served; anything else 404s.
        mount_chunks(&server2, DEPOT_ID, &v2_chunks[2..]).await;
        let report = run_download(
            out.path(),
            v2,
            &test_key_hex(),
            server2.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        let tail_and_changed: u64 = v2_chunks[2..].iter().map(|(_, b)| b.len() as u64).sum();
        assert_eq!(report.downloaded_bytes, tail_and_changed);
        assert_eq!(
            std::fs::read(out.path().join("pak.bin")).expect("pak.bin"),
            v2_content
        );
        assert_eq!(
            std::fs::metadata(out.path().join("pak.bin"))
                .expect("pak.bin")
                .ino(),
            inode_before,
            "an offset-preserving update must patch in place, not rebuild via staging"
        );
    }

    #[test]
    fn dedup_groups_identical_chunks_and_keeps_order() {
        let chunk = |id: u8, offset: u64| ManifestChunk {
            id: [id; 20],
            adler32: u32::from(id),
            offset,
            len_uncompressed: 10,
            len_compressed: 12,
        };
        let grouped = dedup_downloads(vec![chunk(1, 0), chunk(2, 10), chunk(1, 20), chunk(1, 30)]);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0].0.offset, 0);
        assert_eq!(grouped[0].1, vec![20, 30]);
        assert_eq!(grouped[1].0.offset, 10);
        assert!(grouped[1].1.is_empty());
    }

    #[tokio::test]
    async fn fresh_download_then_verify_rerun_downloads_nothing() {
        let server = MockServer::start().await;
        let content: Vec<u8> = (0..2 * CHUNK_SIZE + 12_345)
            .map(|i| (i % 251) as u8)
            .collect();
        let v1 = build_manifest(
            DEPOT_ID,
            1000,
            &[
                ("bin/game.exe", content.clone(), 32),
                ("readme.txt", Vec::new(), 0),
            ],
        );
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            v1.clone(),
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            std::fs::read(out.path().join("bin/game.exe")).expect("game.exe"),
            content
        );
        assert_eq!(
            std::fs::metadata(out.path().join("readme.txt"))
                .expect("readme.txt")
                .len(),
            0
        );

        let state = StateStore::load(out.path());
        assert_eq!(state.installed_gid(DEPOT_ID), Some(1000));

        // Re-run with the SAME manifest: full Steam-style verification, zero network. The new
        // server has no chunk mocks - any wrongful re-download turns into a 404 and fails.
        let server2 = MockServer::start().await;
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server2.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(report.downloaded_bytes, 0, "verify must not re-download");
        assert_eq!(
            std::fs::read(out.path().join("bin/game.exe")).expect("game.exe"),
            content
        );
    }

    #[tokio::test]
    async fn update_downloads_only_changed_chunks_and_keeps_foreign_files() {
        let server1 = MockServer::start().await;
        let v1_content: Vec<u8> = (0..3 * CHUNK_SIZE).map(|i| (i % 199) as u8).collect();
        let pak_content: Vec<u8> = (0..2 * CHUNK_SIZE).map(|i| (i % 61) as u8).collect();
        let v1 = build_manifest(
            DEPOT_ID,
            2000,
            &[
                ("bin/game.exe", v1_content.clone(), 32),
                ("data/pak.bin", pak_content.clone(), 0),
            ],
        );
        mount_chunks(&server1, DEPOT_ID, &chunks_with_offsets(&v1_content)).await;
        mount_chunks(&server1, DEPOT_ID, &chunks_with_offsets(&pak_content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server1.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);

        // A file that is NOT in any manifest: must survive every download untouched.
        std::fs::create_dir_all(out.path().join("mods")).expect("mods dir");
        std::fs::write(out.path().join("mods/extra.ini"), b"keep me").expect("mods file");

        // v2: one additional chunk on game.exe; pak.bin unchanged (same SHA-1 → skipped unread).
        let mut v2_content = v1_content.clone();
        v2_content.extend((0..CHUNK_SIZE).map(|i| (i % 71) as u8));
        let v2 = build_manifest(
            DEPOT_ID,
            2001,
            &[
                ("bin/game.exe", v2_content.clone(), 32),
                ("data/pak.bin", pak_content.clone(), 0),
            ],
        );

        // Only the NEW chunk is served. Any reuse failure → 404 → depot failure → test fails.
        let server2 = MockServer::start().await;
        let v2_chunks = chunks_with_offsets(&v2_content);
        let (new_chunk, new_body) = v2_chunks.last().expect("new chunk").clone();
        mount_chunks(&server2, DEPOT_ID, &[(new_chunk, new_body)]).await;

        let report = run_download(
            out.path(),
            v2,
            &test_key_hex(),
            server2.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            std::fs::read(out.path().join("bin/game.exe")).expect("game.exe"),
            v2_content
        );
        assert_eq!(
            std::fs::read(out.path().join("data/pak.bin")).expect("pak.bin"),
            pak_content
        );
        assert_eq!(
            std::fs::read(out.path().join("mods/extra.ini")).expect("extra.ini"),
            b"keep me"
        );

        let state = StateStore::load(out.path());
        assert_eq!(state.installed_gid(DEPOT_ID), Some(2001));
    }

    /// Progress accounting for the staged-reuse path: the seeds (`FileStarted`, plus the bytes
    /// reported complete by every `ChunkCompleted`) must describe the file's real content and
    /// never exceed it, i.e. copied bytes are counted exactly once.
    #[tokio::test]
    async fn staged_reuse_reports_progress_within_file_size() {
        let server = MockServer::start().await;
        // A single chunk at the front: an update that keeps it forces a whole-file rebuild,
        // so every copied byte goes through staging.
        let v1_content: Vec<u8> = (0..2 * CHUNK_SIZE).map(|i| (i % 137) as u8).collect();
        let v1 = build_manifest(DEPOT_ID, 2100, &[("bin/game.exe", v1_content.clone(), 32)]);
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&v1_content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);

        // v2: a new chunk inserted at the front, so both v1 chunks are reusable but *moved* -
        // that forces the staging rebuild (an append would be patched in place).
        let mut v2_content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 41) as u8).collect();
        v2_content.extend_from_slice(&v1_content);
        let v2 = build_manifest(DEPOT_ID, 2101, &[("bin/game.exe", v2_content.clone(), 32)]);

        let server2 = MockServer::start().await;
        let new_chunks = chunks_with_offsets(&v2_content);
        let (_, new_body) = new_chunks.first().expect("new chunk").clone();
        mount_chunks(
            &server2,
            DEPOT_ID,
            &[(new_chunks.first().expect("c").0.clone(), new_body)],
        )
        .await;

        let events = {
            let downloader = crate::DepotDownloader::builder()
                .cdn_servers(vec![
                    CdnServer::http(server2.address().to_string().as_str()).expect("address"),
                ])
                .build()
                .expect("downloader");
            let request = DownloadRequest::builder()
                .app_id(APP_ID)
                .depots([(v2, test_key_hex())])
                .output_dir(out.path())
                .build()
                .expect("request");
            let mut handle = downloader.download(request);
            let mut seen = Vec::new();
            while let Some(event) = handle.events().recv().await {
                let stop = matches!(event, ProgressEvent::Finished { .. });
                seen.push(event);
                if stop {
                    break;
                }
            }
            handle.join().await.expect("join");
            seen
        };

        let started_size = events
            .iter()
            .find_map(|e| match e {
                ProgressEvent::FileStarted { size, .. } => Some(*size),
                _ => None,
            })
            .expect("FileStarted");
        assert_eq!(started_size, v2_content.len() as u64);

        // Every chunk's cumulative completion stays inside the file, and the reused first
        // chunk is not reported twice over.
        let mut max_completed = 0u64;
        let mut chunk_events = 0usize;
        for event in &events {
            if let ProgressEvent::ChunkCompleted {
                file_bytes_completed,
                ..
            } = event
            {
                chunk_events += 1;
                assert!(
                    *file_bytes_completed <= started_size,
                    "progress {} exceeds file size {}",
                    file_bytes_completed,
                    started_size
                );
                max_completed = max_completed.max(*file_bytes_completed);
            }
        }
        assert_eq!(chunk_events, 1, "only the new chunk is downloaded");
        // 256 KiB copied through staging + 128 KiB just downloaded.
        assert_eq!(max_completed, v2_content.len() as u64);
        assert_eq!(
            std::fs::read(out.path().join("bin/game.exe")).expect("game.exe"),
            v2_content
        );
    }

    #[tokio::test]
    async fn wrong_key_fails_only_that_depot() {
        // Two depots in one request; the second one's key is wrong. The first must still
        // succeed - per-depot failure isolation.
        let server = MockServer::start().await;
        let good_content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 199) as u8).collect();
        let good = build_manifest(481, 3000, &[("bin/ok.exe", good_content.clone(), 32)]);
        let bad = build_manifest(482, 3001, &[("bin/broken.exe", b"irrelevant".to_vec(), 0)]);

        mount_chunks(&server, 481, &chunks_with_offsets(&good_content)).await;
        // Depot 482's chunk URLs are unmocked → 404 → fatal for that depot only.

        let out = tempfile::tempdir().expect("tempdir");
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![
                CdnServer::http(server.address().to_string().as_str()).expect("address"),
            ])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([
                (good, test_key_hex()),
                (bad, util::to_hex_lower(&[0x99; 32])), // wrong key
            ])
            .output_dir(out.path())
            .build()
            .expect("request");

        let mut handle = downloader.download(request);
        while let Some(event) = handle.events().recv().await {
            if matches!(event, ProgressEvent::Finished { .. }) {
                break;
            }
        }
        let report = handle.join().await.expect("join");

        assert_eq!(report.depots.len(), 2);
        let good_report = report
            .depots
            .iter()
            .find(|d| d.depot_id == Some(481))
            .expect("good depot reported");
        let bad_report = report
            .depots
            .iter()
            .find(|d| d.depot_id == Some(482))
            .expect("bad depot reported");
        assert!(
            good_report.is_ok(),
            "good depot must succeed: {:?}",
            good_report
        );
        assert!(bad_report.error.is_some(), "bad depot must fail");
        assert_eq!(
            std::fs::read(out.path().join("bin/ok.exe")).expect("ok.exe"),
            good_content
        );
    }

    #[tokio::test]
    async fn file_verifying_emitted_only_for_verified_existing_files_and_before_started() {
        async fn collect_events(
            out: &std::path::Path,
            manifest: Vec<u8>,
            addr: String,
        ) -> (crate::DownloadReport, Vec<ProgressEvent>) {
            let downloader = crate::DepotDownloader::builder()
                .cdn_servers(vec![CdnServer::http(&addr).expect("address")])
                .build()
                .expect("downloader");
            let request = DownloadRequest::builder()
                .app_id(APP_ID)
                .depots([(manifest, test_key_hex())])
                .output_dir(out)
                .build()
                .expect("request");
            let mut handle = downloader.download(request);
            let mut events = Vec::new();
            while let Some(event) = handle.events().recv().await {
                let done = matches!(event, ProgressEvent::Finished { .. });
                events.push(event);
                if done {
                    break;
                }
            }
            let report = handle.join().await.expect("join");
            (report, events)
        }

        let server1 = MockServer::start().await;
        let game_v1: Vec<u8> = (0..2 * CHUNK_SIZE).map(|i| (i % 199) as u8).collect();
        let pak: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 61) as u8).collect();
        let v1 = build_manifest(
            DEPOT_ID,
            5000,
            &[
                ("bin/game.exe", game_v1.clone(), 32),
                ("data/pak.bin", pak.clone(), 0),
                ("empty.txt", Vec::new(), 0),
            ],
        );
        mount_chunks(&server1, DEPOT_ID, &chunks_with_offsets(&game_v1)).await;
        mount_chunks(&server1, DEPOT_ID, &chunks_with_offsets(&pak)).await;

        let out = tempfile::tempdir().expect("tempdir");

        // 1. Fresh download: no `FileVerifying` events.
        let (report, events) =
            collect_events(out.path(), v1.clone(), server1.address().to_string()).await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, ProgressEvent::FileVerifying { .. })),
            "fresh download must not emit FileVerifying"
        );

        // 2. Same-manifest re-verify: `FileVerifying` fires before `FileStarted` for non-empty
        //    files, and never for empty files.
        let server2 = MockServer::start().await;
        let (report, events) = collect_events(out.path(), v1, server2.address().to_string()).await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        for name in ["bin/game.exe", "data/pak.bin"] {
            let target = std::path::Path::new(name);
            let verifying_idx = events
                .iter()
                .position(
                    |e| matches!(e, ProgressEvent::FileVerifying { path, .. } if path == target),
                )
                .expect("expected FileVerifying");
            let started_idx = events
                .iter()
                .position(
                    |e| matches!(e, ProgressEvent::FileStarted { path, .. } if path == target),
                )
                .expect("expected FileStarted");
            let completed_idx = events
                .iter()
                .position(
                    |e| matches!(e, ProgressEvent::FileCompleted { path, .. } if path == target),
                )
                .expect("expected FileCompleted");
            assert!(
                verifying_idx < started_idx,
                "{name}: verifying before started"
            );
            assert!(
                started_idx < completed_idx,
                "{name}: started before completed"
            );
        }
        assert!(
            !events.iter().any(|e| matches!(
                e,
                ProgressEvent::FileVerifying { path, .. } if path == std::path::Path::new("empty.txt")
            )),
            "empty file must not emit FileVerifying"
        );

        // 3. Update manifest: changed `game.exe` emits `FileVerifying` before `FileStarted`;
        //    unchanged `pak.bin` is fast-skipped with no `FileVerifying`.
        let mut game_v2 = game_v1;
        game_v2.extend((0..CHUNK_SIZE).map(|i| (i % 71) as u8));
        let v2 = build_manifest(
            DEPOT_ID,
            5001,
            &[
                ("bin/game.exe", game_v2.clone(), 32),
                ("data/pak.bin", pak, 0),
                ("empty.txt", Vec::new(), 0),
            ],
        );
        let server3 = MockServer::start().await;
        let v2_chunks = chunks_with_offsets(&game_v2);
        let (new_chunk, new_body) = v2_chunks.last().expect("new chunk").clone();
        mount_chunks(&server3, DEPOT_ID, &[(new_chunk, new_body)]).await;

        let (report, events) = collect_events(out.path(), v2, server3.address().to_string()).await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        let verifying_idx = events
            .iter()
            .position(|e| {
                matches!(e, ProgressEvent::FileVerifying { path, .. } if path == std::path::Path::new("bin/game.exe"))
            })
            .expect("changed file must emit FileVerifying");
        let started_idx = events
            .iter()
            .position(|e| {
                matches!(e, ProgressEvent::FileStarted { path, .. } if path == std::path::Path::new("bin/game.exe"))
            })
            .expect("changed file must emit FileStarted");
        assert!(verifying_idx < started_idx);
        assert!(
            !events.iter().any(|e| matches!(
                e,
                ProgressEvent::FileVerifying { path, .. } if path == std::path::Path::new("data/pak.bin")
            )),
            "fast-skipped file must not emit FileVerifying"
        );
    }

    #[tokio::test]
    async fn cancel_stops_inflight_requests() {
        let server = MockServer::start().await;
        let content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 251) as u8).collect();
        let v1 = build_manifest(DEPOT_ID, 4000, &[("bin/game.exe", content.clone(), 32)]);
        for (chunk, body) in chunks_with_offsets(&content) {
            let hex = util::to_hex_lower(chunk.sha.as_ref().expect("sha"));
            Mock::given(method("GET"))
                .and(path(format!("/depot/{DEPOT_ID}/chunk/{hex}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_bytes(body)
                        .set_delay(Duration::from_secs(120)),
                )
                .mount(&server)
                .await;
        }

        let out = tempfile::tempdir().expect("tempdir");

        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![
                CdnServer::http(server.address().to_string().as_str()).expect("address"),
            ])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(v1, test_key_hex())])
            .output_dir(out.path())
            .build()
            .expect("request");

        let mut handle = downloader.download(request);
        // Wait until the engine is actually inside a chunk fetch.
        while let Some(event) = handle.events().recv().await {
            if matches!(event, ProgressEvent::FileStarted { .. }) {
                break;
            }
        }
        handle.cancel();

        let err = handle.join().await.expect_err("must be cancelled");
        assert!(matches!(err, Error::Cancelled), "was: {err}");
        let _ = content;
    }

    #[tokio::test]
    async fn take_events_keeps_handle_alive_for_join() {
        let server = MockServer::start().await;
        let content: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 131) as u8).collect();
        let manifest = build_manifest(DEPOT_ID, 6000, &[("bin/app.bin", content.clone(), 0)]);
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&content)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![
                CdnServer::http(server.address().to_string().as_str()).expect("address"),
            ])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, test_key_hex())])
            .output_dir(out.path())
            .build()
            .expect("request");

        let mut handle = downloader.download(request);
        let mut rx = handle
            .take_events()
            .expect("first take_events returns Some");
        assert!(
            handle.take_events().is_none(),
            "second take_events must return None"
        );

        let collector = tokio::spawn(async move {
            let mut saw_finished = false;
            while let Some(ev) = rx.recv().await {
                if matches!(ev, ProgressEvent::Finished { .. }) {
                    saw_finished = true;
                }
            }
            saw_finished
        });

        let report = handle.join().await.expect("join must succeed");
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert!(collector.await.expect("collector"), "must observe Finished");
        assert_eq!(
            std::fs::read(out.path().join("bin/app.bin")).expect("app.bin"),
            content
        );
    }

    /// Headless CLIs and services frequently call `.download(req).join().await` without draining
    /// `events()`. A depot emitting more than the 4096-event channel capacity must never deadlock.
    #[tokio::test]
    async fn join_without_draining_events_does_not_deadlock() {
        let server = MockServer::start().await;
        let names: Vec<String> = (0..2_500).map(|i| format!("empty_{i}.txt")).collect();
        let entries: Vec<(&str, Vec<u8>, u32)> = names
            .iter()
            .map(|name| (name.as_str(), Vec::new(), 0))
            .collect();
        let manifest = build_manifest(DEPOT_ID, 6001, &entries);

        let out = tempfile::tempdir().expect("tempdir");
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![
                CdnServer::http(server.address().to_string().as_str()).expect("address"),
            ])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, test_key_hex())])
            .output_dir(out.path())
            .build()
            .expect("request");

        let report =
            tokio::time::timeout(Duration::from_secs(15), downloader.download(request).join())
                .await
                .expect("join without draining events must not deadlock")
                .expect("join");
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(report.depots[0].files, 2_500);
    }

    #[tokio::test]
    async fn concurrent_downloads_into_same_output_dir_succeed() {
        let server = MockServer::start().await;
        let a_v1: Vec<u8> = (0..2 * CHUNK_SIZE).map(|i| (i % 193) as u8).collect();
        let b_v1: Vec<u8> = (0..2 * CHUNK_SIZE).map(|i| (i % 197) as u8).collect();
        mount_chunks(&server, 481, &chunks_with_offsets(&a_v1)).await;
        mount_chunks(&server, 482, &chunks_with_offsets(&b_v1)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers(vec![
                CdnServer::http(server.address().to_string().as_str()).expect("address"),
            ])
            .build()
            .expect("downloader");

        // Pre-install v1 of both depots.
        let req_init = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([
                (
                    build_manifest(481, 7000, &[("a.bin", a_v1.clone(), 0)]),
                    test_key_hex(),
                ),
                (
                    build_manifest(482, 7001, &[("b.bin", b_v1.clone(), 0)]),
                    test_key_hex(),
                ),
            ])
            .output_dir(out.path())
            .build()
            .expect("init req");
        assert!(
            downloader
                .download(req_init)
                .join()
                .await
                .expect("init")
                .is_ok()
        );

        // Now run two separate v2 updates concurrently against the SAME output_dir, both
        // shifting chunk offsets so both actively use staging directories at the same time.
        let mut a_v2: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 31) as u8).collect();
        a_v2.extend_from_slice(&a_v1);
        let mut b_v2: Vec<u8> = (0..CHUNK_SIZE).map(|i| (i % 37) as u8).collect();
        b_v2.extend_from_slice(&b_v1);
        mount_chunks(&server, 481, &chunks_with_offsets(&a_v2)[..1]).await;
        mount_chunks(&server, 482, &chunks_with_offsets(&b_v2)[..1]).await;

        let req_a = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(
                build_manifest(481, 7010, &[("a.bin", a_v2.clone(), 0)]),
                test_key_hex(),
            )])
            .output_dir(out.path())
            .build()
            .expect("req a");
        let req_b = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(
                build_manifest(482, 7011, &[("b.bin", b_v2.clone(), 0)]),
                test_key_hex(),
            )])
            .output_dir(out.path())
            .build()
            .expect("req b");

        let (res_a, res_b) = tokio::join!(
            downloader.download(req_a).join(),
            downloader.download(req_b).join()
        );
        assert!(res_a.expect("run a").is_ok());
        assert!(res_b.expect("run b").is_ok());
        assert_eq!(std::fs::read(out.path().join("a.bin")).expect("a"), a_v2);
        assert_eq!(std::fs::read(out.path().join("b.bin")).expect("b"), b_v2);

        let state = StateStore::load(out.path());
        assert_eq!(state.installed_gid(481), Some(7010));
        assert_eq!(state.installed_gid(482), Some(7011));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_are_created_and_updated() {
        let server = MockServer::start().await;
        let lib_v1 = b"shared-lib-v1".to_vec();
        let lib_v2 = b"shared-lib-v2".to_vec();
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&lib_v1)).await;
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&lib_v2)).await;

        let out = tempfile::tempdir().expect("tempdir");
        let v1 = build_manifest_with_symlinks(
            DEPOT_ID,
            8000,
            &[("lib/libfoo.so.1", lib_v1.clone(), 0)],
            &[
                ("lib/libfoo.so", "libfoo.so.1"),
                ("bin/alias", "../lib/libfoo.so.1"),
            ],
        );
        let report = run_download(
            out.path(),
            v1,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            std::fs::read_link(out.path().join("lib/libfoo.so")).expect("read_link"),
            Path::new("libfoo.so.1")
        );
        assert_eq!(
            std::fs::read(out.path().join("lib/libfoo.so")).expect("read through link"),
            lib_v1
        );
        assert_eq!(
            std::fs::read_link(out.path().join("bin/alias")).expect("read_link alias"),
            Path::new("../lib/libfoo.so.1")
        );

        // Update manifest retargets the symlink to v2.
        let v2 = build_manifest_with_symlinks(
            DEPOT_ID,
            8001,
            &[("lib/libfoo.so.2", lib_v2.clone(), 0)],
            &[("lib/libfoo.so", "libfoo.so.2")],
        );
        let report = run_download(
            out.path(),
            v2,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(
            std::fs::read_link(out.path().join("lib/libfoo.so")).expect("updated link"),
            Path::new("libfoo.so.2")
        );
        assert_eq!(
            std::fs::read(out.path().join("lib/libfoo.so")).expect("read updated link"),
            lib_v2
        );
    }

    #[tokio::test]
    async fn escaping_symlink_target_is_rejected() {
        let server = MockServer::start().await;
        let manifest = build_manifest_with_symlinks(
            DEPOT_ID,
            8002,
            &[],
            &[("bin/escape", "../../etc/passwd")],
        );

        let out = tempfile::tempdir().expect("tempdir");
        let report = run_download(
            out.path(),
            manifest,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(
            report.has_failures(),
            "escaping symlink must fail the depot"
        );
        assert!(
            std::fs::symlink_metadata(out.path().join("bin/escape")).is_err(),
            "escaping symlink must never be created"
        );
    }

    #[tokio::test]
    async fn cancel_during_server_discovery_returns_cancelled() {
        let out = tempfile::tempdir().expect("tempdir");
        let manifest = build_manifest(DEPOT_ID, 9000, &[("readme.txt", Vec::new(), 0)]);
        // No cdn_servers override -> engine would hit Steam's public directory unless cancelled.
        let downloader = crate::DepotDownloader::new().expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, test_key_hex())])
            .output_dir(out.path())
            .build()
            .expect("request");

        let handle = downloader.download(request);
        handle.cancel();
        let err = handle.join().await.expect_err("must be cancelled");
        assert!(matches!(err, Error::Cancelled), "was: {err}");
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn set_executable_bit_applies_exec_mode_and_respects_umask() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");

        // 0o644 -> 0o755 (r bits on u/g/o -> +x on u/g/o).
        let file = dir.path().join("tool");
        std::fs::write(&file, b"#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        set_executable_bit(&file).expect("set_executable_bit");
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o755);

        // 0o600 -> 0o700 (must not leak group/other +x under restrictive umask).
        let private = dir.path().join("private_tool");
        std::fs::write(&private, b"#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        set_executable_bit(&private).expect("set_executable_bit");
        let private_mode = std::fs::metadata(&private)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(private_mode & 0o777, 0o700);
    }

    #[test]
    fn blocking_parallelism_scales_and_clamps_across_core_counts() {
        assert_eq!(blocking_parallelism(1, 1), (4, 1));
        assert_eq!(blocking_parallelism(2, 8), (4, 2));
        assert_eq!(blocking_parallelism(4, 8), (4, 4));
        assert_eq!(blocking_parallelism(8, 8), (8, 8));
        assert_eq!(blocking_parallelism(12, 24), (8, 12));
        assert_eq!(blocking_parallelism(128, 4), (8, 4));
        assert_eq!(blocking_parallelism(64, 32), (8, 16));
        assert_eq!(blocking_parallelism(128, 64), (8, 16));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_chaining_escape_is_blocked() {
        let server = MockServer::start().await;
        let out = tempfile::tempdir().expect("tempdir");

        // Entry 1 maps `a/b/l1 -> ../..` (resolving to `out`).
        // Entry 2 tries to traverse `a/b/l1/esc -> ../../../outside` to escape `out`.
        let manifest = build_manifest_with_symlinks(
            DEPOT_ID,
            9100,
            &[],
            &[("a/b/l1", "../.."), ("a/b/l1/esc", "../../../outside")],
        );
        let report = run_download(
            out.path(),
            manifest,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.has_failures(), "symlink chaining escape must fail");
        assert!(std::fs::symlink_metadata(out.path().join("esc")).is_err());

        // Target-side chaining: `x/l1 -> ..`, then `y/l2 -> ../x/l1/x/l1/../../../outside`.
        let out2 = tempfile::tempdir().expect("tempdir");
        let manifest2 = build_manifest_with_symlinks(
            DEPOT_ID,
            9101,
            &[],
            &[("x/l1", ".."), ("y/l2", "../x/l1/x/l1/../../../outside")],
        );
        let report2 = run_download(
            out2.path(),
            manifest2,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(
            report2.has_failures(),
            "target-side symlink chaining must fail"
        );
        assert!(std::fs::symlink_metadata(out2.path().join("y/l2")).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn replacing_existing_symlink_with_regular_file_does_not_overwrite_target() {
        let server = MockServer::start().await;
        let payload = b"new regular file bytes".to_vec();
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&payload)).await;

        let outside = tempfile::tempdir().expect("outside");
        let victim = outside.path().join("victim.txt");
        std::fs::write(&victim, b"do not touch").expect("write victim");

        let out = tempfile::tempdir().expect("out");
        std::os::unix::fs::symlink(&victim, out.path().join("app.bin")).expect("symlink");

        let manifest = build_manifest(DEPOT_ID, 9200, &[("app.bin", payload.clone(), 0)]);
        let report = run_download(
            out.path(),
            manifest,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.is_ok(), "depots: {:?}", report.depots);
        assert_eq!(std::fs::read(&victim).expect("victim"), b"do not touch");
        assert!(
            !std::fs::symlink_metadata(out.path().join("app.bin"))
                .expect("meta")
                .file_type()
                .is_symlink(),
            "app.bin must now be a regular file, not a symlink"
        );
        assert_eq!(
            std::fs::read(out.path().join("app.bin")).expect("app"),
            payload
        );
    }

    #[tokio::test]
    async fn verifying_intact_readonly_file_succeeds() {
        let server = MockServer::start().await;
        let payload = b"readonly file content".to_vec();
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&payload)).await;

        let out = tempfile::tempdir().expect("out");
        let manifest = build_manifest(DEPOT_ID, 9300, &[("cfg.ini", payload.clone(), 0)]);
        let first = run_download(
            out.path(),
            manifest.clone(),
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(first.is_ok(), "depots: {:?}", first.depots);

        // Mark file read-only, then re-verify with the same manifest.
        let path = out.path().join("cfg.ini");
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).expect("set readonly");

        let second = run_download(
            out.path(),
            manifest,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(second.is_ok(), "depots: {:?}", second.depots);
        assert_eq!(second.downloaded_bytes, 0);

        // Restore write permission so tempdir cleanup succeeds on Windows too.
        clear_readonly(&path);
    }

    #[tokio::test]
    async fn manifest_targeting_state_dir_is_rejected() {
        let server = MockServer::start().await;
        let payload = b"{\"depots\":{}}".to_vec();
        mount_chunks(&server, DEPOT_ID, &chunks_with_offsets(&payload)).await;

        let out = tempfile::tempdir().expect("out");
        let manifest = build_manifest(
            DEPOT_ID,
            9400,
            &[(".DepotDownloader/depots.json", payload, 0)],
        );
        let report = run_download(
            out.path(),
            manifest,
            &test_key_hex(),
            server.address().to_string(),
        )
        .await;
        assert!(report.has_failures());
        assert_eq!(
            report.depots[0].error.as_ref().map(|e| e.kind),
            Some(crate::ErrorKind::Manifest)
        );
    }

    #[tokio::test]
    async fn cancel_does_not_deadlock_when_taken_event_channel_is_not_drained() {
        let server = MockServer::start().await;
        let mut entries = Vec::new();
        for i in 0..200 {
            entries.push((format!("empty/{i:04}.txt"), Vec::new(), 0));
        }
        let borrowed: Vec<(&str, Vec<u8>, u32)> = entries
            .iter()
            .map(|(p, d, f)| (p.as_str(), d.clone(), *f))
            .collect();
        let manifest = build_manifest(DEPOT_ID, 9500, &borrowed);

        let out = tempfile::tempdir().expect("out");
        let downloader = crate::DepotDownloader::builder()
            .cdn_servers([CdnServer::http(&server.address().to_string()).expect("addr")])
            .build()
            .expect("downloader");
        let request = DownloadRequest::builder()
            .app_id(APP_ID)
            .depots([(manifest, test_key_hex())])
            .output_dir(out.path())
            .build()
            .expect("request");

        let mut handle = downloader.download(request);
        let _held_rx = handle.take_events().expect("take events");
        handle.cancel();
        let joined = tokio::time::timeout(Duration::from_secs(5), handle.join())
            .await
            .expect("join must not deadlock on undrained event channel");
        assert!(matches!(joined, Err(Error::Cancelled) | Ok(_)));
    }
}
