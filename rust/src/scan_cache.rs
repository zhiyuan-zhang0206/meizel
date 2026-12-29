use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compact_bin;
use crate::model::FileScan;
use crate::universe::fast_git_common_dir;

pub const CACHE_DIR_NAME: &str = "meizel-rs-cache-v1";
const SCHEMA_VERSION: u32 = 2;
pub const SHARD_COUNT: usize = 16;
// Same conservative racy-timestamp guard used by git index checks.
pub const RACY_WINDOW_NS: i128 = 2_000_000_000;

pub fn shard_of(path: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (h as usize) & (SHARD_COUNT - 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSig {
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub ino: u64,
}

impl FileSig {
    pub fn mtime_ns(self) -> i128 {
        (self.mtime_sec as i128) * 1_000_000_000 + (self.mtime_nsec as i128)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileStamp {
    pub path: String,
    pub sig: FileSig,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirStamp {
    pub path: String,
    pub sig: FileSig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaStamp {
    pub index_sig: Option<FileSig>,
    pub head_sig: Option<FileSig>,
    pub exclude_sig: Option<FileSig>,
    pub index_sha256: Option<String>,
    pub head_sha256: Option<String>,
    pub exclude_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedCheckResult {
    pub exit_code: i32,
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    pub budget_markdown: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanesCacheEntry {
    pub version: u32,
    pub exe_sig: FileSig,
    pub saved_at_ns: i128,
    pub meta: MetaStamp,
    pub dirs: Vec<DirStamp>,
    pub files: Vec<FileStamp>,
    pub static_tests: BTreeSet<String>,
    pub native_tests: BTreeSet<String>,
    pub reasons: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedPyScan {
    pub sig: FileSig,
    pub sha256: String,
    pub deps: Vec<String>,
    pub scan: FileScan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTsScan {
    pub sig: FileSig,
    pub sha256: String,
    pub enums: Vec<String>,
    pub scan: FileScan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckCacheEntry {
    pub version: u32,
    pub exe_sig: FileSig,
    pub saved_at_ns: i128,
    pub meta: MetaStamp,
    pub dirs: Vec<DirStamp>,
    pub tracked_files: Vec<FileStamp>,
    pub result: CachedCheckResult,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactsOutputCacheEntry {
    pub version: u32,
    pub exe_sig: FileSig,
    pub saved_at_ns: i128,
    pub meta: MetaStamp,
    pub dirs: Vec<DirStamp>,
    pub tracked_files: Vec<FileStamp>,
    pub output_json: String,
}

#[derive(Debug, Clone)]
pub struct ScanCacheContext {
    pub dir: Option<PathBuf>,
    pub enabled: bool,
}

impl ScanCacheContext {
    pub fn open(root: &Path, no_cache: bool) -> Self {
        if no_cache {
            return Self {
                dir: None,
                enabled: false,
            };
        }
        let dir = fast_git_common_dir(root)
            .and_then(|_| git_dir_for_meta(root))
            .map(|git_dir| git_dir.join(CACHE_DIR_NAME));
        Self {
            enabled: dir.is_some(),
            dir,
        }
    }

    pub fn lanes_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("lanes.json"))
    }

    pub fn check_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("check.json"))
    }

    pub fn facts_out_path(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("facts-out.json"))
    }

    pub fn scans_dir(&self) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join("scans-v2"))
    }

    pub fn scans_index_path(&self) -> Option<PathBuf> {
        self.scans_dir().map(|d| d.join("index.bin"))
    }

    pub fn scans_shard_path(&self, shard: usize) -> Option<PathBuf> {
        self.scans_dir().map(|d| d.join(format!("{shard:02x}.bin")))
    }
}

pub fn now_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn sha256_file(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|b| sha256_bytes(&b))
}

#[cfg(unix)]
pub fn file_sig(path: &Path) -> Option<FileSig> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).ok()?;
    Some(FileSig {
        size: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec() as u32,
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec() as u32,
        ino: meta.ino(),
    })
}

#[cfg(not(unix))]
pub fn file_sig(path: &Path) -> Option<FileSig> {
    let meta = fs::symlink_metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    Some(FileSig {
        size: meta.len(),
        mtime_sec: mtime.as_secs() as i64,
        mtime_nsec: mtime.subsec_nanos(),
        ctime_sec: 0,
        ctime_nsec: 0,
        ino: 0,
    })
}

pub fn current_exe_sig() -> Option<FileSig> {
    let exe = std::env::current_exe().ok()?;
    file_sig(&exe)
}

fn git_dir_for_meta(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    let content = fs::read_to_string(&dot_git).ok()?;
    let raw = content.lines().next()?.strip_prefix("gitdir:")?.trim();
    let path = PathBuf::from(raw);
    let resolved = if path.is_absolute() {
        path
    } else {
        root.join(path)
    };
    resolved.is_dir().then_some(resolved)
}

pub fn capture_meta(root: &Path) -> Option<MetaStamp> {
    let git_dir = git_dir_for_meta(root)?;
    let common_dir = fast_git_common_dir(root)?;
    let index_path = git_dir.join("index");
    let head_path = git_dir.join("HEAD");
    let exclude_path = common_dir.join("info/exclude");
    Some(MetaStamp {
        index_sig: file_sig(&index_path),
        head_sig: file_sig(&head_path),
        exclude_sig: file_sig(&exclude_path),
        index_sha256: sha256_file(&index_path),
        head_sha256: sha256_file(&head_path),
        exclude_sha256: sha256_file(&exclude_path),
    })
}

fn meta_matches(
    path: &Path,
    saved_sig: Option<FileSig>,
    saved_sha: Option<&str>,
    saved_at_ns: i128,
) -> bool {
    let cur_sig = file_sig(path);
    if cur_sig != saved_sig {
        // Check content hash fallback only when both exist.
        if let (Some(_), Some(prev_sha)) = (cur_sig, saved_sha) {
            return sha256_file(path).as_deref() == Some(prev_sha);
        }
        return false;
    }
    if let Some(sig) = cur_sig
        && sig.mtime_ns() >= saved_at_ns - RACY_WINDOW_NS
    {
        return match saved_sha {
            Some(prev_sha) => sha256_file(path).as_deref() == Some(prev_sha),
            None => false,
        };
    }
    true
}

fn meta_stamp_valid(root: &Path, stamp: &MetaStamp, saved_at_ns: i128) -> bool {
    let Some(git_dir) = git_dir_for_meta(root) else {
        return false;
    };
    let Some(common_dir) = fast_git_common_dir(root) else {
        return false;
    };
    meta_matches(
        &git_dir.join("index"),
        stamp.index_sig,
        stamp.index_sha256.as_deref(),
        saved_at_ns,
    ) && meta_matches(
        &git_dir.join("HEAD"),
        stamp.head_sig,
        stamp.head_sha256.as_deref(),
        saved_at_ns,
    ) && meta_matches(
        &common_dir.join("info/exclude"),
        stamp.exclude_sig,
        stamp.exclude_sha256.as_deref(),
        saved_at_ns,
    )
}

fn dirs_valid(root: &Path, dirs: &[DirStamp], saved_at_ns: i128) -> bool {
    dirs.par_iter().all(|stamp| {
        let path = if stamp.path.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&stamp.path)
        };
        let Some(cur) = file_sig(&path) else {
            return false;
        };
        cur == stamp.sig && cur.mtime_ns() < saved_at_ns - RACY_WINDOW_NS
    })
}

fn files_all_valid(root: &Path, files: &[FileStamp], saved_at_ns: i128) -> bool {
    files.par_iter().all(|stamp| {
        let path = root.join(&stamp.path);
        let Some(cur) = file_sig(&path) else {
            return false;
        };
        if cur == stamp.sig && cur.mtime_ns() < saved_at_ns - RACY_WINDOW_NS {
            return true;
        }
        sha256_file(&path).as_deref() == Some(stamp.sha256.as_str())
    })
}

pub fn capture_dirs(root: &Path, rel_dirs: &[String]) -> Vec<DirStamp> {
    let mut unique: Vec<String> = rel_dirs
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !unique.iter().any(|d| d.is_empty()) {
        unique.insert(0, String::new());
    }
    unique
        .par_iter()
        .filter_map(|rel| {
            let path = if rel.is_empty() {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            let sig = file_sig(&path)?;
            Some(DirStamp {
                path: rel.clone(),
                sig,
            })
        })
        .collect()
}

pub fn capture_files(root: &Path, rel_files: &[String], hash_all: bool) -> Vec<FileStamp> {
    rel_files
        .par_iter()
        .filter_map(|rel| {
            let path = root.join(rel);
            let sig = file_sig(&path)?;
            let sha256 = if hash_all {
                sha256_file(&path).unwrap_or_default()
            } else {
                String::new()
            };
            Some(FileStamp {
                path: rel.clone(),
                sig,
                sha256,
            })
        })
        .collect()
}

pub fn capture_files_no_hash(
    root: &Path,
    rel_files: &[String],
    saved_at_ns: i128,
) -> Vec<FileStamp> {
    rel_files
        .par_iter()
        .filter_map(|rel| {
            let path = root.join(rel);
            let sig = file_sig(&path)?;
            let sha256 = if sig.mtime_ns() >= saved_at_ns - RACY_WINDOW_NS {
                sha256_file(&path).unwrap_or_default()
            } else {
                String::new()
            };
            Some(FileStamp {
                path: rel.clone(),
                sig,
                sha256,
            })
        })
        .collect()
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) {
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = parent.join(format!(
        ".{}.{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("cache"),
        std::process::id(),
        now_ns()
    ));
    if fs::write(&tmp, bytes).is_ok() {
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) {
    let Ok(bytes) = serde_json::to_vec(value) else {
        return;
    };
    atomic_write_bytes(path, &bytes);
}

pub(crate) fn atomic_write_bin<T: Serialize>(path: &Path, value: &T) {
    let Ok(bytes) = compact_bin::encode(value) else {
        return;
    };
    atomic_write_bytes(path, &bytes);
}

pub fn load_valid_lanes(ctx: &ScanCacheContext, root: &Path) -> Option<LanesCacheEntry> {
    if !ctx.enabled {
        return None;
    }
    let path = ctx.lanes_path()?;
    let bytes = fs::read(&path).ok()?;
    let entry: LanesCacheEntry = serde_json::from_slice(&bytes).ok()?;
    if entry.version != SCHEMA_VERSION || Some(entry.exe_sig) != current_exe_sig() {
        return None;
    }
    if !meta_stamp_valid(root, &entry.meta, entry.saved_at_ns) {
        return None;
    }
    if !dirs_valid(root, &entry.dirs, entry.saved_at_ns) {
        return None;
    }
    if !files_all_valid(root, &entry.files, entry.saved_at_ns) {
        return None;
    }
    Some(entry)
}

pub fn save_lanes(
    ctx: &ScanCacheContext,
    root: &Path,
    dir_paths: &[String],
    file_paths: &[String],
    static_tests: &BTreeSet<String>,
    native_tests: &BTreeSet<String>,
    reasons: &[(String, String)],
) {
    if !ctx.enabled {
        return;
    }
    let (Some(path), Some(exe_sig), Some(meta)) =
        (ctx.lanes_path(), current_exe_sig(), capture_meta(root))
    else {
        return;
    };
    let saved_at_ns = now_ns();
    let entry = LanesCacheEntry {
        version: SCHEMA_VERSION,
        exe_sig,
        saved_at_ns,
        meta,
        dirs: capture_dirs(root, dir_paths),
        files: capture_files(root, file_paths, true),
        static_tests: static_tests.clone(),
        native_tests: native_tests.clone(),
        reasons: reasons.to_vec(),
    };
    atomic_write_json(&path, &entry);
}

pub fn load_valid_check(ctx: &ScanCacheContext, root: &Path) -> Option<CachedCheckResult> {
    if !ctx.enabled {
        return None;
    }
    let path = ctx.check_path()?;
    let bytes = fs::read(&path).ok()?;
    let entry: CheckCacheEntry = serde_json::from_slice(&bytes).ok()?;
    if entry.version != SCHEMA_VERSION || Some(entry.exe_sig) != current_exe_sig() {
        return None;
    }
    if !meta_stamp_valid(root, &entry.meta, entry.saved_at_ns)
        || !dirs_valid(root, &entry.dirs, entry.saved_at_ns)
        || !files_unchanged(root, &entry.tracked_files, entry.saved_at_ns)
    {
        return None;
    }
    Some(entry.result)
}

pub fn save_check(
    ctx: &ScanCacheContext,
    root: &Path,
    dir_paths: &[String],
    tracked_paths: &[String],
    result: CachedCheckResult,
) {
    if !ctx.enabled {
        return;
    }
    let (Some(path), Some(exe_sig), Some(meta)) =
        (ctx.check_path(), current_exe_sig(), capture_meta(root))
    else {
        return;
    };
    let saved_at_ns = now_ns();
    let entry = CheckCacheEntry {
        version: SCHEMA_VERSION,
        exe_sig,
        saved_at_ns,
        meta,
        dirs: capture_dirs(root, dir_paths),
        tracked_files: capture_files_no_hash(root, tracked_paths, saved_at_ns),
        result,
    };
    atomic_write_json(&path, &entry);
}

pub fn load_valid_facts_out(ctx: &ScanCacheContext, root: &Path) -> Option<String> {
    if !ctx.enabled {
        return None;
    }
    let path = ctx.facts_out_path()?;
    let bytes = fs::read(&path).ok()?;
    let entry: FactsOutputCacheEntry = serde_json::from_slice(&bytes).ok()?;
    if entry.version != SCHEMA_VERSION || Some(entry.exe_sig) != current_exe_sig() {
        return None;
    }
    if !meta_stamp_valid(root, &entry.meta, entry.saved_at_ns)
        || !dirs_valid(root, &entry.dirs, entry.saved_at_ns)
        || !files_unchanged(root, &entry.tracked_files, entry.saved_at_ns)
    {
        return None;
    }
    Some(entry.output_json)
}

pub fn save_facts_out(
    ctx: &ScanCacheContext,
    root: &Path,
    dir_paths: &[String],
    tracked_paths: &[String],
    output_json: String,
) {
    if !ctx.enabled {
        return;
    }
    let (Some(path), Some(exe_sig), Some(meta)) =
        (ctx.facts_out_path(), current_exe_sig(), capture_meta(root))
    else {
        return;
    };
    let saved_at_ns = now_ns();
    let entry = FactsOutputCacheEntry {
        version: SCHEMA_VERSION,
        exe_sig,
        saved_at_ns,
        meta,
        dirs: capture_dirs(root, dir_paths),
        tracked_files: capture_files_no_hash(root, tracked_paths, saved_at_ns),
        output_json,
    };
    atomic_write_json(&path, &entry);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScansIndex {
    pub version: u32,
    pub exe_sig: FileSig,
    pub saved_at_ns: i128,
    pub policy_sha256: String,
    pub manifests_sha256: String,
    pub py_layout_sha256: String,
    pub sources_sha256: String,
    pub ts_layout_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScansShard {
    pub py: BTreeMap<String, CachedPyScan>,
    pub ts: BTreeMap<String, CachedTsScan>,
}

pub struct LoadedScans {
    pub index: ScansIndex,
    pub shards: Vec<Option<ScansShard>>,
}

pub fn load_scans_index(ctx: &ScanCacheContext) -> Option<ScansIndex> {
    if !ctx.enabled {
        return None;
    }
    let path = ctx.scans_index_path()?;
    let bytes = fs::read(&path).ok()?;
    let index: ScansIndex = compact_bin::decode(&bytes).ok()?;
    if index.version != SCHEMA_VERSION || Some(index.exe_sig) != current_exe_sig() {
        return None;
    }
    Some(index)
}

pub fn load_scans_shards(ctx: &ScanCacheContext) -> Vec<Option<ScansShard>> {
    if !ctx.enabled {
        return vec![None; SHARD_COUNT];
    }
    (0..SHARD_COUNT)
        .into_par_iter()
        .map(|i| {
            let path = ctx.scans_shard_path(i)?;
            let bytes = fs::read(&path).ok()?;
            compact_bin::decode::<ScansShard>(&bytes).ok()
        })
        .collect()
}

pub fn load_scans(ctx: &ScanCacheContext) -> Option<LoadedScans> {
    let index = load_scans_index(ctx)?;
    let shards = load_scans_shards(ctx);
    Some(LoadedScans { index, shards })
}

pub fn save_scans_shard(ctx: &ScanCacheContext, shard_idx: usize, shard: &ScansShard) {
    if !ctx.enabled {
        return;
    }
    if let Some(path) = ctx.scans_shard_path(shard_idx) {
        atomic_write_bin(&path, shard);
    }
}

pub fn save_scans_index(ctx: &ScanCacheContext, index: &ScansIndex) {
    if !ctx.enabled {
        return;
    }
    if let Some(path) = ctx.scans_index_path() {
        atomic_write_bin(&path, index);
    }
}

pub struct ScansIndexPayload {
    pub saved_at_ns: i128,
    pub policy_sha256: String,
    pub manifests_sha256: String,
    pub py_layout_sha256: String,
    pub sources_sha256: String,
    pub ts_layout_sha256: String,
}

pub fn new_scans_index(payload: ScansIndexPayload) -> Option<ScansIndex> {
    let exe_sig = current_exe_sig()?;
    Some(ScansIndex {
        version: SCHEMA_VERSION,
        exe_sig,
        saved_at_ns: payload.saved_at_ns,
        policy_sha256: payload.policy_sha256,
        manifests_sha256: payload.manifests_sha256,
        py_layout_sha256: payload.py_layout_sha256,
        sources_sha256: payload.sources_sha256,
        ts_layout_sha256: payload.ts_layout_sha256,
    })
}

fn files_unchanged(root: &Path, files: &[FileStamp], saved_at_ns: i128) -> bool {
    files.par_iter().all(|stamp| {
        let path = root.join(&stamp.path);
        let Some(cur) = file_sig(&path) else {
            return false;
        };
        if cur == stamp.sig && cur.mtime_ns() < saved_at_ns - RACY_WINDOW_NS {
            return true;
        }
        !stamp.sha256.is_empty() && sha256_file(&path).as_deref() == Some(stamp.sha256.as_str())
    })
}
