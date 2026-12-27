//! `<output_dir>/.DepotDownloader/` bookkeeping.
//!
//! Layout (compatible with what DepotDownloader writes, so tools can share caches):
//!
//! ```text
//! <output>/.DepotDownloader/
//! ├── depots.json                        {"depots": {"731": {"gid": 7617…, "updated_unix": …}}}
//! ├── 731_7617088375292372759.manifest   raw Steam manifest of the installed version
//! ├── 731_7617088375292372759.manifest.sha   SHA-1 of the manifest file (DepotDownloader interop)
//! └── staging/                           in-flight files (chunk reuse downloads)
//! ```

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::util;

pub(crate) const STATE_DIR_NAME: &str = ".DepotDownloader";
const STATE_FILE_NAME: &str = "depots.json";
const STATE_LOCK_NAME: &str = ".state.lock";
const RUN_STAGING_PREFIX: &str = "run-";
const RUN_LOCK_NAME: &str = ".lock";
/// On filesystems where OS file locking is unavailable/no-op (e.g. some FUSE/exFAT mounts),
/// avoid pruning staging directories modified within this window so live sibling processes are
/// not disturbed.
const NO_LOCK_PRUNE_GRACE: Duration = Duration::from_secs(60);

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);
/// In-process registry of currently live per-run staging directories (canonicalized paths),
/// backing up OS file locks on filesystems (e.g. FUSE/NFS/exFAT) where `flock` may be
/// unsupported or a no-op.
static ACTIVE_STAGING_DIRS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct StateFile {
    version: u32,
    depots: BTreeMap<String, DepotState>,
}

#[derive(Serialize, Deserialize, Clone)]
struct DepotState {
    /// Installed manifest gid.
    gid: u64,
    updated_unix: u64,
}

/// RAII handle for one download run's isolated staging directory:
/// `<output_dir>/.DepotDownloader/staging/run-<pid>-<seq>-<nanos>/`.
///
/// Each run gets its own directory and holds an exclusive lock on `.lock` inside it so
/// concurrent runs targeting the same `output_dir` never collide or delete each other's
/// in-flight staging files. Dropping the guard releases the lock and removes the directory;
/// leftovers from a crashed process (unlocked automatically by the OS) are pruned on the next
/// run.
pub(crate) struct RunStaging {
    dir: PathBuf,
    canonical_dir: PathBuf,
    lock: Option<std::fs::File>,
}

impl RunStaging {
    pub(crate) fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for RunStaging {
    fn drop(&mut self) {
        // Drop the lock handle before deleting the directory (required on Windows, where an
        // open file prevents removing its parent directory).
        drop(self.lock.take());
        let _ = std::fs::remove_dir_all(&self.dir);
        if let Ok(mut active) = ACTIVE_STAGING_DIRS.lock() {
            active.remove(&self.canonical_dir);
        }
    }
}

/// Per-output-directory state. Cheap to construct; mutations go through
/// [`StateStore::commit_depot`], which is only called after a depot fully succeeded.
pub(crate) struct StateStore {
    root: PathBuf,
    state: StateFile,
}

impl StateStore {
    /// Load existing state (a missing or corrupt state file is treated as "no state" -
    /// verification still protects the downloads, so a corrupt state file only costs
    /// performance, never correctness).
    pub(crate) fn load(output_dir: &Path) -> Self {
        let root = output_dir.join(STATE_DIR_NAME);
        let state = load_state_file(&root);
        StateStore { root, state }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    pub(crate) fn manifest_cache_path(&self, depot_id: u32, gid: u64) -> PathBuf {
        self.root.join(format!("{depot_id}_{gid}.manifest"))
    }

    /// Which manifest gid was last fully installed for this depot?
    pub(crate) fn installed_gid(&self, depot_id: u32) -> Option<u64> {
        self.state.depots.get(&depot_id.to_string()).map(|s| s.gid)
    }

    /// Load the cached manifest bytes for a depot's currently installed gid, if still on disk
    /// and consistent with its `.manifest.sha` sidecar (when present).
    pub(crate) fn cached_manifest_bytes(&self, depot_id: u32) -> Option<(u64, Vec<u8>)> {
        let gid = self.installed_gid(depot_id)?;
        let path = self.manifest_cache_path(depot_id, gid);
        let bytes = std::fs::read(&path).ok()?;
        let sha_path = path.with_extension("manifest.sha");
        if let Ok(expected_sha) = std::fs::read(&sha_path)
            && expected_sha.as_slice() != util::sha1(&bytes).as_slice()
        {
            return None;
        }
        Some((gid, bytes))
    }

    pub(crate) fn ensure_dirs(&self) -> Result<()> {
        ensure_real_dir(&self.root)?;
        ensure_real_dir(&self.staging_dir())?;
        Ok(())
    }

    /// Allocate an isolated staging directory for one download run and prune any stale staging
    /// directories left behind by crashed runs.
    ///
    /// Safe to call concurrently from multiple tasks or processes sharing the same `output_dir`:
    /// live sibling runs hold both an in-process canonical registration and an exclusive `.lock`
    /// file and are never touched.
    pub(crate) fn create_run_staging(&self) -> Result<RunStaging> {
        self.ensure_dirs()?;
        // Serialize pruning + creating & locking our run dir against sibling runs starting at
        // the exact same moment so neither can observe the other's directory before its `.lock`
        // is acquired.
        let state_lock = acquire_exclusive_lock(&self.root.join(STATE_LOCK_NAME));
        let lock_supported = state_lock.is_some();
        self.prune_stale_staging(lock_supported);

        let canonical_staging =
            std::fs::canonicalize(self.staging_dir()).unwrap_or_else(|_| self.staging_dir());

        let (dir, canonical_dir) = create_unique_run_dir(&self.staging_dir(), &canonical_staging)?;

        // Register in-process BEFORE releasing the directory into existence with `.lock` so
        // no concurrent in-process run on a no-flock mount can prune it in the gap.
        if let Ok(mut active) = ACTIVE_STAGING_DIRS.lock() {
            active.insert(canonical_dir.clone());
        }
        let lock = acquire_exclusive_lock(&dir.join(RUN_LOCK_NAME));
        Ok(RunStaging {
            dir,
            canonical_dir,
            lock,
        })
    }

    fn prune_stale_staging(&self, lock_supported: bool) {
        let Ok(entries) = std::fs::read_dir(self.staging_dir()) else {
            return;
        };
        let active_snapshot: HashSet<PathBuf> = ACTIVE_STAGING_DIRS
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();

        for entry in entries.flatten() {
            let path = entry.path();
            let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if active_snapshot.contains(&canonical) {
                continue;
            }
            let Ok(ft) = entry.file_type() else { continue };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };

            if ft.is_dir() && name.starts_with(RUN_STAGING_PREFIX) {
                let lock_path = path.join(RUN_LOCK_NAME);
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&lock_path)
                {
                    Ok(file) => {
                        if !lock_supported {
                            // Without OS file locks, avoid disturbing recently touched dirs that
                            // may belong to a live sibling process.
                            let recent = entry
                                .metadata()
                                .ok()
                                .and_then(|m| m.modified().ok())
                                .and_then(|t| SystemTime::now().duration_since(t).ok())
                                .is_some_and(|age| age < NO_LOCK_PRUNE_GRACE);
                            if recent {
                                continue;
                            }
                        }
                        if file.try_lock().is_ok() {
                            // No live process or task holds this run's lock -> leftover from crash.
                            drop(file);
                            let _ = std::fs::remove_dir_all(&path);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && lock_supported => {
                        // Holding `_state_lock` guarantees no sibling run is mid-creation, so a
                        // `run-*` dir without `.lock` is an orphaned leftover (e.g. partial
                        // Windows cleanup after a sharing violation).
                        let _ = std::fs::remove_dir_all(&path);
                    }
                    Err(_) => continue,
                }
            }
        }
    }

    /// Record a fully completed depot: persist the manifest (plus `.sha` sidecar for
    /// DepotDownloader interop), update `depots.json`, and finally remove stale manifests for
    /// that depot.
    ///
    /// Serialized with a lock file and reloaded before merging so concurrent runs targeting
    /// different depots in the same `output_dir` never clobber each other's state. All writes
    /// go through exclusive `create_new` tmp-file + `sync_all` + rename, and `depots.json` is
    /// committed *before* deleting old manifests so a mid-commit crash never leaves `depots.json`
    /// pointing at a deleted manifest.
    pub(crate) fn commit_depot(
        &mut self,
        depot_id: u32,
        gid: u64,
        manifest_bytes: &[u8],
    ) -> Result<()> {
        self.ensure_dirs()?;
        let _state_lock = acquire_exclusive_lock(&self.root.join(STATE_LOCK_NAME));

        let manifest_path = self.manifest_cache_path(depot_id, gid);
        write_atomic(&manifest_path, manifest_bytes)?;
        write_atomic(
            &manifest_path.with_extension("manifest.sha"),
            &util::sha1(manifest_bytes),
        )?;

        // Reload from disk under the lock before merging so sibling depots committed by a
        // concurrent run are preserved.
        let mut latest = load_state_file(&self.root);
        latest.version = 1;
        latest.depots.insert(
            depot_id.to_string(),
            DepotState {
                gid,
                updated_unix: now_unix(),
            },
        );

        let json = serde_json::to_vec_pretty(&latest)
            .map_err(|e| Error::TaskFailed(format!("failed to serialize state: {e}")))?;
        write_atomic(&self.root.join(STATE_FILE_NAME), &json)?;
        self.state = latest;

        // Only remove manifests of older installs AFTER `depots.json` points to the new gid.
        if let Ok(entries) = std::fs::read_dir(self.root()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let prefix = format!("{depot_id}_");
                if name.starts_with(&prefix)
                    && name.ends_with(".manifest")
                    && entry.path() != manifest_path
                {
                    let _ = std::fs::remove_file(entry.path());
                    let _ = std::fs::remove_file(entry.path().with_extension("manifest.sha"));
                }
            }
        }
        Ok(())
    }
}

fn ensure_real_dir(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Error::Manifest(format!(
            "refusing to use symlinked state directory '{}'",
            dir.display()
        ))),
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(Error::IoWithPath {
            path: dir.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "state path exists and is not a directory",
            ),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(Error::io_path(dir))
        }
        Err(e) => Err(Error::io_path(dir)(e)),
    }
}

fn create_unique_run_dir(
    staging_root: &Path,
    canonical_staging: &Path,
) -> Result<(PathBuf, PathBuf)> {
    for _ in 0..16 {
        let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let name = format!("{RUN_STAGING_PREFIX}{}-{seq}-{nanos:x}", std::process::id());
        let dir = staging_root.join(&name);
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                let canonical_dir = canonical_staging.join(&name);
                return Ok((dir, canonical_dir));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::io_path(&dir)(e)),
        }
    }
    Err(Error::IoWithPath {
        path: staging_root.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique staging directory",
        ),
    })
}

fn load_state_file(root: &Path) -> StateFile {
    std::fs::read(root.join(STATE_FILE_NAME))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Best-effort exclusive file lock. Returns `None` if the underlying filesystem does not
/// support file locking (so downloads on exotic FUSE/network mounts still proceed).
fn acquire_exclusive_lock(path: &Path) -> Option<std::fs::File> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .ok()?;
    file.lock().ok()?;
    Some(file)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let base_name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .unwrap_or_else(|| std::ffi::OsString::from("state"));

    for _ in 0..16 {
        let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let mut tmp_name = base_name.clone();
        tmp_name.push(format!(".{}.{seq}.{nanos:x}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp_name);

        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::io_path(&tmp)(e)),
        };

        if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::io_path(&tmp)(err));
        }
        drop(file);

        if let Err(err) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::io_path(path)(err));
        }
        return Ok(());
    }

    Err(Error::IoWithPath {
        path: path.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp file",
        ),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = StateStore::load(dir.path());
        assert_eq!(store.installed_gid(731), None);

        store
            .commit_depot(731, 42, b"fake-manifest-bytes")
            .expect("commit");
        assert_eq!(store.installed_gid(731), Some(42));

        let reloaded = StateStore::load(dir.path());
        assert_eq!(reloaded.installed_gid(731), Some(42));
        let (gid, bytes) = reloaded
            .cached_manifest_bytes(731)
            .expect("cached manifest");
        assert_eq!(gid, 42);
        assert_eq!(bytes, b"fake-manifest-bytes");
    }

    #[test]
    fn tampered_cached_manifest_rejected_by_sha_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = StateStore::load(dir.path());
        store.commit_depot(731, 42, b"original").expect("commit");

        // Corrupt the cached manifest without matching its `.manifest.sha` sidecar.
        std::fs::write(store.manifest_cache_path(731, 42), b"tampered").expect("tamper");
        assert!(store.cached_manifest_bytes(731).is_none());
    }

    #[test]
    fn commit_replaces_old_manifest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = StateStore::load(dir.path());
        store.commit_depot(731, 1, b"old").expect("commit old");
        store.commit_depot(731, 2, b"new").expect("commit new");

        let reloaded = StateStore::load(dir.path());
        assert_eq!(reloaded.installed_gid(731), Some(2));
        let (gid, bytes) = reloaded.cached_manifest_bytes(731).expect("cached");
        assert_eq!((gid, bytes.as_slice()), (2_u64, b"new".as_slice()));
        assert!(!reloaded.manifest_cache_path(731, 1).exists());
    }

    #[test]
    fn corrupt_state_is_tolerated() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join(STATE_DIR_NAME)).expect("mkdir");
        std::fs::write(
            dir.path().join(STATE_DIR_NAME).join(STATE_FILE_NAME),
            b"not json",
        )
        .expect("write garbage");
        let store = StateStore::load(dir.path());
        assert_eq!(store.installed_gid(731), None);
    }

    #[test]
    fn concurrent_staging_dirs_are_isolated_and_cleaned_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::load(dir.path());

        let staging_a = store.create_run_staging().expect("staging a");
        let path_a = staging_a.path().to_path_buf();
        let file_a = path_a.join("in_flight.tmp");
        std::fs::write(&file_a, b"run a bytes").expect("write a");

        let staging_b = store.create_run_staging().expect("staging b");
        let path_b = staging_b.path().to_path_buf();
        assert_ne!(path_a, path_b);
        assert_eq!(std::fs::read(&file_a).expect("still there"), b"run a bytes");

        drop(staging_a);
        assert!(!path_a.exists(), "dropped run's staging dir is cleaned up");
        assert!(path_b.exists(), "sibling run's staging dir stays alive");

        drop(staging_b);
        assert!(!path_b.exists());
    }

    #[test]
    fn stale_unlocked_and_lockless_staging_dirs_are_pruned_on_next_run() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = StateStore::load(dir.path());
        store.ensure_dirs().expect("dirs");

        // Unlocked leftover with `.lock`.
        let stale = store.staging_dir().join("run-999999-0");
        std::fs::create_dir_all(&stale).expect("mkdir stale");
        std::fs::write(stale.join(RUN_LOCK_NAME), b"").expect("lock file");
        std::fs::write(stale.join("partial.tmp"), b"garbage").expect("partial");

        // Orphaned leftover missing `.lock` (e.g. partial Windows cleanup).
        let orphaned = store.staging_dir().join("run-999998-0");
        std::fs::create_dir_all(&orphaned).expect("mkdir orphaned");
        std::fs::write(orphaned.join("partial.tmp"), b"garbage").expect("partial");

        let _active = store.create_run_staging().expect("new staging");
        assert!(
            !stale.exists(),
            "stale unlocked staging dir should be pruned"
        );
        assert!(
            !orphaned.exists(),
            "orphaned lockless staging dir should be pruned"
        );
    }

    #[test]
    fn concurrent_commit_depot_preserves_sibling_depots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store_a = StateStore::load(dir.path());
        let mut store_b = StateStore::load(dir.path());

        store_a.commit_depot(731, 10, b"m1").expect("commit a");
        store_b.commit_depot(732, 20, b"m2").expect("commit b");

        let reloaded = StateStore::load(dir.path());
        assert_eq!(reloaded.installed_gid(731), Some(10));
        assert_eq!(reloaded.installed_gid(732), Some(20));
    }
}
