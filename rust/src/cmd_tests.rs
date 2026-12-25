use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use rayon::prelude::*;
use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::parse_module;
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use rusqlite::{Connection, Error as SqliteError, ErrorCode, params};
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};

use crate::roles::{check_table as check_roles_table, select_packages};
use crate::universe::Universe;

const FACT_DYNAMIC_FIXTURE: i64 = 1;
const FACT_DYNAMIC_IMPORT: i64 = 2;
const FACT_IMPORT_ONLY: i64 = 4;
const FACT_PYTESTER_NATIVE: i64 = 8;
const FACT_SYNTAX_ERROR: i64 = 16;
const FACT_UNANCHORED_READ: i64 = 32;

const SCHEMA: &str = "v1";
const PASS_PREFIX: &str = "test-pass:v1:";
const POLICY_FILE: &str = "meizel.policy.toml";

const CACHE_DB: &str = "meizel-scan-cache-v1.sqlite3";
const CACHE_DEFAULT_MAX_MB: u64 = 256;
const CACHE_TOUCH_INTERVAL_S: i64 = 3600;
const MIB: u64 = 1024 * 1024;
const CACHE_DDL: &str = "CREATE TABLE scan_cache (k TEXT PRIMARY KEY, v TEXT NOT NULL, used_at INTEGER NOT NULL, sz INTEGER NOT NULL)";
const CACHE_LEGACY_GET_SQL: &str =
    "SELECT s.k, s.v FROM scan_cache AS s JOIN json_each(?) AS j ON s.k = j.value";
const CACHE_GET_SQL: &str = "SELECT s.k, s.v, (unixepoch() - s.used_at) > ? FROM scan_cache AS s JOIN json_each(?) AS j ON s.k = j.value";
const CACHE_TOUCH_SQL: &str =
    "UPDATE scan_cache SET used_at = unixepoch() WHERE k IN (SELECT value FROM json_each(?))";
const CACHE_PUT_SQL: &str =
    "INSERT OR REPLACE INTO scan_cache (k, v, used_at, sz) VALUES (?, ?, unixepoch(), ?)";
const CACHE_LIST_SQL: &str = "SELECT k, v FROM scan_cache WHERE substr(k, 1, ?) = ?";
const CACHE_DELETE_SQL: &str = "DELETE FROM scan_cache WHERE k = ?";
const CACHE_EVICT_SQL: &str = "SELECT rowid, sz FROM scan_cache WHERE (substr(k, 1, 5) = 'pass:') = ? ORDER BY used_at, rowid LIMIT 256";

const CODE_ROLE_NAMES: &[&str] = &[
    "application",
    "standalone",
    "templates",
    "examples",
    "tooling",
];
const CONFIG_EXACT: &[&str] = &[
    "pyproject.toml",
    "pytest.ini",
    "meizel.policy.toml",
    "meizel.toml",
    "path_scopes.toml",
];
const GLOBAL_NAMES: &[&str] = &[
    "conftest.py",
    "pyproject.toml",
    "pytest.ini",
    "uv.lock",
    ".python-version",
    "meizel.policy.toml",
];
const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    ".venv",
    ".worktrees",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "tmp",
    "dist",
    "build",
];

const DYN_MOD_CALLS: &[&str] = &[
    "importlib.import_module",
    "import_module",
    "__import__",
    "runpy.run_module",
    "pytest.importorskip",
    "importorskip",
];
const DYN_FILE_CALLS: &[&str] = &[
    "runpy.run_path",
    "spec_from_file_location",
    "importlib.util.spec_from_file_location",
];
const ANCHORED_READ_ATTRS: &[&str] = &[
    "read_text",
    "read_bytes",
    "open",
    "rglob",
    "glob",
    "iterdir",
];
const UNANCHORED_READ_ATTRS: &[&str] = &[
    "read_text",
    "read_bytes",
    "open",
    "rglob",
    "glob",
    "iterdir",
    "listdir",
    "scandir",
    "walk",
    "iterglob",
];
const UNANCHORED_READ_FUNCTIONS: &[&str] = &[
    "open",
    "io.open",
    "os.listdir",
    "os.scandir",
    "os.walk",
    "glob.glob",
    "glob.iglob",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copytree",
];
const CWD_READS: &[&str] = &["os.getcwd", "Path.cwd", "pathlib.Path.cwd"];
const TMP_ROOTS: &[&str] = &[
    "tmp_path",
    "tmp_path_factory",
    "tmpdir",
    "tmpdir_factory",
    "tmp",
];

const NOISE_WITH_VALUE: &[&str] = &[
    "-n",
    "--numprocesses",
    "--dist",
    "--junit-xml",
    "--junitxml",
    "--count",
    "--files-from",
    "--durations",
    "--durations-min",
    "--tb",
    "--color",
];
const TAKES_VALUE: &[&str] = &[
    "-m",
    "-k",
    "-p",
    "-c",
    "-W",
    "-o",
    "--ignore",
    "--ignore-glob",
    "--rootdir",
    "--deselect",
    "--confcutdir",
    "--import-mode",
    "--maxfail",
];

// ---------------------------------------------------------------------------
// Public CLI types and entry points
// ---------------------------------------------------------------------------

pub struct TestsOpts {
    pub lane: Option<String>,
    pub changed: Option<Vec<String>>,
    pub changed_files: Option<String>,
    pub base_ref: Option<String>,
    pub as_json: bool,
}

pub enum TestCacheCmd {
    Plan {
        lane: String,
        tests_file: Option<String>,
        closures_file: Option<String>,
        pytest_arg: Vec<String>,
        env: Vec<String>,
        ttl_days: i64,
    },
    Record {
        plan: String,
        junit: Vec<String>,
        run: String,
    },
    Report {
        plan: String,
        junit: Vec<String>,
        durations: Option<String>,
        strict: bool,
    },
    Export {
        ttl_days: i64,
    },
    Import {
        file: String,
        ttl_days: i64,
    },
    Prune {
        ttl_days: i64,
    },
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel tests` using the
/// stat-verified fast lanes cache before touching git or SQLite.
pub fn run_tests_fast(
    root: &Path,
    base: &Path,
    opts: &TestsOpts,
    cache: &crate::scan_cache::ScanCacheContext,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    if opts.lane.is_none() && opts.changed.is_none() && opts.changed_files.is_none() {
        return Err("tests requires --lane, --changed, or --changed-files".to_string());
    }
    if let Some(ref lane) = opts.lane
        && lane != "static"
        && lane != "native"
    {
        return Err(format!(
            "invalid --lane {lane:?} (expected static or native)"
        ));
    }

    if opts.changed.is_none() && opts.changed_files.is_none() {
        let lane = opts.lane.as_deref().unwrap_or("static");
        if let Some(cached) = crate::scan_cache::load_valid_lanes(cache, root) {
            return Ok(format_lanes_output(
                lane,
                &cached.static_tests,
                &cached.native_tests,
                &cached.reasons,
                opts.as_json,
            ));
        }
        let universe = if crate::universe::fast_git_common_dir(root).is_some() {
            Universe::from_repo(root).map_err(|e| e.to_string())?
        } else {
            Universe::non_git(root)
        };
        if universe.git_common_dir().is_none() {
            let state = load_test_graph_state(&universe, "", None, false)?;
            let lanes = derive_test_lanes(&state.checkout, &state.facts);
            return Ok(format_lanes_output(
                lane,
                &lanes.static_tests,
                &lanes.native_tests,
                &lanes.reasons,
                opts.as_json,
            ));
        }
        let scanner = fallback_scanner_digest(&universe.root);
        let digests = git_test_digests(&universe);
        let lanes = load_lanes_with_digests(&universe, &scanner, &digests, cache.enabled)?;
        if cache.enabled {
            let (dir_paths, file_paths) = lane_cache_inputs(&universe, &digests);
            crate::scan_cache::save_lanes(
                cache,
                root,
                &dir_paths,
                &file_paths,
                &lanes.static_tests,
                &lanes.native_tests,
                &lanes.reasons,
            );
        }
        return Ok(format_lanes_output(
            lane,
            &lanes.static_tests,
            &lanes.native_tests,
            &lanes.reasons,
            opts.as_json,
        ));
    }

    let universe = if crate::universe::fast_git_common_dir(root).is_some() {
        Universe::from_repo(root).map_err(|e| e.to_string())?
    } else {
        Universe::non_git(root)
    };
    run_tests_with_cache(&universe, base, opts, cache.enabled)
}

fn format_lanes_output(
    lane: &str,
    static_tests: &BTreeSet<String>,
    native_tests: &BTreeSet<String>,
    reasons: &[(String, String)],
    as_json: bool,
) -> (i32, Vec<String>, Vec<String>) {
    let chosen: Vec<String> = if lane == "static" {
        static_tests.iter().cloned().collect()
    } else {
        native_tests.iter().cloned().collect()
    };
    if as_json {
        let mut obj = BTreeMap::new();
        obj.insert("count".to_string(), JsonVal::Int(chosen.len() as i64));
        obj.insert("lane".to_string(), JsonVal::Str(lane.to_string()));
        if lane == "native" {
            let mut rmap = BTreeMap::new();
            for (k, v) in reasons {
                rmap.insert(k.clone(), JsonVal::Str(v.clone()));
            }
            obj.insert("reasons".to_string(), JsonVal::Obj(rmap));
        }
        obj.insert(
            "tests".to_string(),
            JsonVal::Arr(chosen.into_iter().map(JsonVal::Str).collect()),
        );
        return (
            0,
            vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Pretty)],
            Vec::new(),
        );
    }
    (0, chosen, Vec::new())
}

fn lane_cache_inputs(
    universe: &Universe,
    digests: &BTreeMap<String, String>,
) -> (Vec<String>, Vec<String>) {
    let mut dirs: BTreeSet<String> = universe.dirs.iter().cloned().collect();
    dirs.insert(String::new());
    let mut files = BTreeSet::new();
    for rel in digests.keys() {
        if rel.ends_with(".py")
            || is_test_config_file(rel)
            || rel.rsplit('/').next().unwrap_or(rel) == ".gitignore"
        {
            files.insert(rel.clone());
            let mut cur = crate::model::parent_of(rel);
            while !cur.is_empty() {
                dirs.insert(cur.to_string());
                cur = crate::model::parent_of(cur);
            }
        }
    }
    for rel in &universe.files_sorted {
        if rel.rsplit('/').next().unwrap_or(rel) == ".gitignore" {
            files.insert(rel.clone());
        }
    }
    (dirs.into_iter().collect(), files.into_iter().collect())
}

fn run_tests_with_cache(
    universe: &Universe,
    base: &Path,
    opts: &TestsOpts,
    use_cache: bool,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    if opts.lane.is_none() && opts.changed.is_none() && opts.changed_files.is_none() {
        return Err("tests requires --lane, --changed, or --changed-files".to_string());
    }
    if let Some(ref lane) = opts.lane
        && lane != "static"
        && lane != "native"
    {
        return Err(format!(
            "invalid --lane {lane:?} (expected static or native)"
        ));
    }

    let scanner = fallback_scanner_digest(&universe.root);

    if opts.changed.is_none() && opts.changed_files.is_none() {
        let lane = opts.lane.as_deref().unwrap_or("static");
        let lanes = load_lanes(universe, &scanner, use_cache)?;
        return Ok(format_lanes_output(
            lane,
            &lanes.static_tests,
            &lanes.native_tests,
            &lanes.reasons,
            opts.as_json,
        ));
    }

    let rel_changed = read_changed_targets(
        &universe.root,
        base,
        opts.changed.as_deref(),
        opts.changed_files.as_deref(),
    )?;
    let state = load_test_graph_state(universe, &scanner, None, use_cache)?;
    let base_available = opts
        .base_ref
        .as_deref()
        .is_some_and(|r| base_facts_available(universe, r));
    let selection =
        select_impacted_tests(&rel_changed, &state.checkout, &state.facts, base_available);

    let mut selected = selection.tests;
    if let Some(ref lane) = opts.lane {
        let lanes = load_lanes_with_state(universe, &scanner, &state, use_cache)?;
        let allowed = if lane == "static" {
            &lanes.static_tests
        } else {
            &lanes.native_tests
        };
        selected.retain(|t| allowed.contains(t));
    }

    if opts.as_json {
        let mut obj = BTreeMap::new();
        obj.insert("count".to_string(), JsonVal::Int(selected.len() as i64));
        obj.insert("decision".to_string(), JsonVal::Str(selection.decision));
        obj.insert(
            "diagnostics".to_string(),
            JsonVal::Arr(
                selection
                    .diagnostics
                    .into_iter()
                    .map(JsonVal::Str)
                    .collect(),
            ),
        );
        obj.insert(
            "lane".to_string(),
            match &opts.lane {
                Some(l) => JsonVal::Str(l.clone()),
                None => JsonVal::Null,
            },
        );
        obj.insert("reason".to_string(), JsonVal::Str(selection.reason));
        obj.insert(
            "tests".to_string(),
            JsonVal::Arr(selected.into_iter().map(JsonVal::Str).collect()),
        );
        return Ok((
            0,
            vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Pretty)],
            Vec::new(),
        ));
    }

    let mut stderr = Vec::new();
    if selection.decision == "FULL" {
        stderr.push(format!(
            "meizel: full suite required ({})",
            selection.reason
        ));
    }
    Ok((0, selected, stderr))
}

/// `host_env` holds python/implementation/platform/machine (+ declared `env:<NAME>` values)
/// when supplied by `meizel/entry.py` via env var `MEIZEL_HOST_ENV_JSON` (or computed directly
/// if absent); `scanner_digest` comes from `MEIZEL_SCANNER_DIGEST` if supplied, else computed
/// deterministically from `meizel/` sources (or binary digest fallback).
pub fn run_test_cache(
    universe: &Universe,
    base: &Path,
    cmd: &TestCacheCmd,
    today: &str,
    host_env: &BTreeMap<String, String>,
    scanner_digest: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    match cmd {
        TestCacheCmd::Plan {
            lane,
            tests_file,
            closures_file,
            pytest_arg,
            env,
            ttl_days,
        } => run_cache_plan(
            universe,
            base,
            lane,
            tests_file.as_deref(),
            closures_file.as_deref(),
            pytest_arg,
            env,
            *ttl_days,
            today,
            host_env,
            scanner_digest,
        ),
        TestCacheCmd::Record { plan, junit, run } => {
            run_cache_record(universe, base, plan, junit, run, today)
        }
        TestCacheCmd::Report {
            plan,
            junit,
            durations,
            strict,
        } => run_cache_report(base, plan, junit, durations.as_deref(), *strict),
        TestCacheCmd::Export { ttl_days } => run_cache_export(universe, today, *ttl_days),
        TestCacheCmd::Import { file, ttl_days } => {
            run_cache_import(universe, base, file, today, *ttl_days)
        }
        TestCacheCmd::Prune { ttl_days } => run_cache_prune(universe, today, *ttl_days),
    }
}

// ---------------------------------------------------------------------------
// Hashing, JSON formatting (Python json.dumps parity), dates, paths
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hash_test_tree(scanner_ver: &str, digests: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(scanner_ver.as_bytes());
    hasher.update(b"\0");
    for (rel, digest) in digests {
        if rel.ends_with(".py") || is_test_config_file(rel) {
            hasher.update(rel.as_bytes());
            hasher.update(b":");
            hasher.update(digest.as_bytes());
            hasher.update(b"\0");
        }
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn fallback_scanner_digest(root: &Path) -> String {
    if let Ok(val) = std::env::var("MEIZEL_SCANNER_DIGEST")
        && !val.is_empty()
    {
        return val;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"meizel-rs\0");
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(bytes) = fs::read(&exe) {
            hasher.update(bytes);
        } else {
            hasher.update(exe.to_string_lossy().as_bytes());
        }
    }
    let policy = root.join(POLICY_FILE);
    if policy.is_file()
        && let Ok(bytes) = fs::read(&policy)
    {
        hasher.update(b"policy\0");
        hasher.update(bytes);
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    format!("rs:{out}")
}

/// Encodes a string matching Python `json.dumps(s, ensure_ascii=True)`.
fn py_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

#[derive(Clone)]
enum JsonVal {
    Null,
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

#[derive(Clone, Copy)]
enum JsonFmt {
    Default,
    Pretty,
}

fn format_py_float(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            "-Infinity".to_string()
        } else {
            "Infinity".to_string()
        };
    }
    serde_json::Number::from_f64(v)
        .map(|n| n.to_string())
        .unwrap_or_else(|| "0.0".to_string())
}

fn write_py_json(val: &JsonVal, fmt: JsonFmt, depth: usize, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Int(i) => {
            let _ = write!(out, "{i}");
        }
        JsonVal::Float(f) => out.push_str(&format_py_float(*f)),
        JsonVal::Str(s) => out.push_str(&py_json_str(s)),
        JsonVal::Arr(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            match fmt {
                JsonFmt::Default => {
                    out.push('[');
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        write_py_json(item, fmt, depth + 1, out);
                    }
                    out.push(']');
                }
                JsonFmt::Pretty => {
                    out.push_str("[\n");
                    let indent = "  ".repeat(depth + 1);
                    let close_indent = "  ".repeat(depth);
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push_str(",\n");
                        }
                        out.push_str(&indent);
                        write_py_json(item, fmt, depth + 1, out);
                    }
                    out.push('\n');
                    out.push_str(&close_indent);
                    out.push(']');
                }
            }
        }
        JsonVal::Obj(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            match fmt {
                JsonFmt::Default => {
                    out.push('{');
                    for (i, (k, v)) in map.iter().enumerate() {
                        if i > 0 {
                            out.push_str(", ");
                        }
                        out.push_str(&py_json_str(k));
                        out.push_str(": ");
                        write_py_json(v, fmt, depth + 1, out);
                    }
                    out.push('}');
                }
                JsonFmt::Pretty => {
                    out.push_str("{\n");
                    let indent = "  ".repeat(depth + 1);
                    let close_indent = "  ".repeat(depth);
                    for (i, (k, v)) in map.iter().enumerate() {
                        if i > 0 {
                            out.push_str(",\n");
                        }
                        out.push_str(&indent);
                        out.push_str(&py_json_str(k));
                        out.push_str(": ");
                        write_py_json(v, fmt, depth + 1, out);
                    }
                    out.push('\n');
                    out.push_str(&close_indent);
                    out.push('}');
                }
            }
        }
    }
}

fn format_py_json(val: &JsonVal, fmt: JsonFmt) -> String {
    let mut out = String::new();
    write_py_json(val, fmt, 0, &mut out);
    out
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn date_to_jdn(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    if !s[0..4].bytes().all(|c| c.is_ascii_digit())
        || !s[5..7].bytes().all(|c| c.is_ascii_digit())
        || !s[8..10].bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let a = (14 - month) / 12;
    let y = year + 4800 - a;
    let m = month + 12 * a - 3;
    Some(day + (153 * m + 2) / 5 + 365 * y + y / 4 - y / 100 + y / 400 - 32045)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_best_effort(path: &Path) -> PathBuf {
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let lex = normalize_lexical(&abs);
    if let Ok(canon) = fs::canonicalize(&lex) {
        return canon;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = lex.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return canon;
        }
        cur = parent;
    }
    lex
}

fn relative_target(root: &Path, base: &Path, raw: &str) -> Result<String, String> {
    let canon_root = resolve_best_effort(root);
    let resolved = resolve_best_effort(&base.join(raw));
    let rel = resolved
        .strip_prefix(&canon_root)
        .map_err(|_| format!("{raw}: outside the repository {}", root.display()))?;
    let s = rel.to_string_lossy().replace('\\', "/");
    Ok(if s == "." { String::new() } else { s })
}

fn read_text_at(base: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(base.join(rel)).map_err(|e| format!("{rel}: cannot read: {e}"))
}

fn read_lines(base: &Path, rel: &str) -> Result<Vec<String>, String> {
    let text = read_text_at(base, rel)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn read_json_at(base: &Path, rel: &str) -> Result<serde_json::Value, String> {
    let text = fs::read_to_string(base.join(rel))
        .map_err(|e| format!("{rel}: cannot read as JSON: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{rel}: cannot read as JSON: {e}"))
}

fn read_changed_targets(
    root: &Path,
    base: &Path,
    raw_changed: Option<&[String]>,
    changed_file: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut collected: Vec<String> = raw_changed.map(<[String]>::to_vec).unwrap_or_default();
    if let Some(cf) = changed_file {
        let text = fs::read_to_string(base.join(cf))
            .map_err(|e| format!("{cf}: cannot read changed-files list: {e}"))?;
        collected.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string),
        );
    }
    collected
        .iter()
        .map(|p| relative_target(root, base, p))
        .collect()
}

fn rpartition_slash(s: &str) -> (&str, &str) {
    match s.rsplit_once('/') {
        Some((dir, name)) => (dir, name),
        None => ("", s),
    }
}

fn first_segment(s: &str) -> &str {
    s.split('/').next().unwrap_or(s)
}

fn starts_with_any(s: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p.as_str()))
}

// ---------------------------------------------------------------------------
// SQLite scan cache (matches meizel/checkout.py schema & locking)
// ---------------------------------------------------------------------------

fn cache_max_bytes() -> u64 {
    std::env::var("MEIZEL_SCAN_CACHE_MAX_MB")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&mib| mib >= 1)
        .map(|mib| mib.saturating_mul(MIB))
        .unwrap_or(CACHE_DEFAULT_MAX_MB * MIB)
}

fn cache_trim_target_bytes(max_bytes: u64) -> u64 {
    (max_bytes.saturating_mul(3) / 4).max(1)
}

fn cache_file_bytes(db_path: &Path) -> u64 {
    let mut total = 0u64;
    let wal_name = format!(
        "{}-wal",
        db_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(CACHE_DB)
    );
    for path in [db_path.to_path_buf(), db_path.with_file_name(wal_name)] {
        if let Ok(meta) = fs::metadata(&path) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn with_sidecar(db_path: &Path, suffix: &str) -> PathBuf {
    let name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(CACHE_DB);
    db_path.with_file_name(format!("{name}{suffix}"))
}

fn open_cache_lock(db_path: &Path, exclusive: bool) -> std::io::Result<fs::File> {
    let lock_path = with_sidecar(db_path, ".lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&lock_path)?;
    let res = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    match res {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => {
            Err(std::io::Error::from(std::io::ErrorKind::WouldBlock))
        }
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

fn open_sqlite(path: &Path, timeout_ms: u64) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_millis(timeout_ms))?;
    Ok(conn)
}

fn cache_pragma_i64(conn: &Connection, sql: &str) -> rusqlite::Result<i64> {
    conn.query_row(sql, [], |row| row.get(0))
}

fn cache_is_corrupt(err: &SqliteError) -> bool {
    matches!(
        err,
        SqliteError::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase
            )
    )
}

fn cache_row_size(key: &str, value: &str) -> i64 {
    (key.len() + value.len()) as i64
}

fn reclaim_cache_pages(conn: &Connection) -> rusqlite::Result<()> {
    {
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    }
    {
        let mut stmt = conn.prepare("PRAGMA wal_checkpoint(TRUNCATE)")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    }
    Ok(())
}

fn evict_cache_rows(
    conn: &Connection,
    mut excess_bytes: i64,
    pass_rows: bool,
) -> rusqlite::Result<i64> {
    let flag: i64 = i64::from(pass_rows);
    while excess_bytes > 0 {
        let mut victims = Vec::new();
        {
            let mut stmt = conn.prepare(CACHE_EVICT_SQL)?;
            let mut rows = stmt.query(params![flag])?;
            while let Some(row) = rows.next()? {
                let rowid: i64 = row.get(0)?;
                let sz: i64 = row.get(1)?;
                victims.push(rowid);
                excess_bytes -= sz;
                if excess_bytes <= 0 {
                    break;
                }
            }
        }
        if victims.is_empty() {
            break;
        }
        let mut del = conn.prepare("DELETE FROM scan_cache WHERE rowid = ?")?;
        for rowid in victims {
            del.execute(params![rowid])?;
        }
    }
    Ok(excess_bytes)
}

fn trim_cache_db(conn: &Connection, db_path: &Path, max_bytes: u64) -> rusqlite::Result<()> {
    reclaim_cache_pages(conn)?;
    for _ in 0..3 {
        if cache_file_bytes(db_path) <= max_bytes {
            return Ok(());
        }
        let page_count = cache_pragma_i64(conn, "PRAGMA page_count")?;
        let freelist = cache_pragma_i64(conn, "PRAGMA freelist_count")?;
        let page_size = cache_pragma_i64(conn, "PRAGMA page_size")?;
        let active_bytes = (page_count - freelist).max(0) * page_size;
        let total_size = cache_pragma_i64(conn, "SELECT COALESCE(SUM(sz), 0) FROM scan_cache")?;
        let ratio = (active_bytes as f64 / total_size.max(1) as f64).max(1.0);
        let target_size = (cache_trim_target_bytes(max_bytes) as f64 / ratio) as i64;
        let excess = {
            let tx = conn.unchecked_transaction()?;
            let left = evict_cache_rows(&tx, total_size - target_size, false)?;
            tx.commit()?;
            left
        };
        reclaim_cache_pages(conn)?;
        if excess > 0 && cache_file_bytes(db_path) > max_bytes {
            let tx = conn.unchecked_transaction()?;
            let _ = evict_cache_rows(&tx, excess, true)?;
            tx.commit()?;
            reclaim_cache_pages(conn)?;
        }
    }
    Ok(())
}

fn salvage_cache_passes(db_path: &Path, max_bytes: u64) -> Vec<(String, String, i64)> {
    if !db_path.is_file() {
        return Vec::new();
    }
    let Ok(conn) = open_sqlite(db_path, 500) else {
        return Vec::new();
    };
    let Ok(mut stmt) =
        conn.prepare("SELECT k, v FROM scan_cache WHERE k >= 'pass:' AND k < 'pass;' LIMIT 50000")
    else {
        return Vec::new();
    };
    let mut remaining = cache_trim_target_bytes(max_bytes) as i64;
    let mut out = Vec::new();
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(row)) = rows.next() {
            let Ok(k) = row.get::<_, String>(0) else {
                break;
            };
            let Ok(v) = row.get::<_, String>(1) else {
                break;
            };
            let sz = cache_row_size(&k, &v);
            remaining -= sz;
            if remaining < 0 {
                break;
            }
            out.push((k, v, sz));
        }
    }
    out
}

fn rebuild_cache_db(db_path: &Path, max_bytes: u64) -> Result<(), String> {
    let tmp_name = format!(
        ".{}.rebuild",
        db_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(CACHE_DB)
    );
    let tmp_path = db_path.with_file_name(tmp_name);
    let res = (|| -> Result<(), String> {
        let _ = fs::remove_file(&tmp_path);
        let salvaged = salvage_cache_passes(db_path, max_bytes);
        {
            let conn = open_sqlite(&tmp_path, 500).map_err(|e| e.to_string())?;
            conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
                .map_err(|e| e.to_string())?;
            let _ = conn
                .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            conn.execute_batch(CACHE_DDL).map_err(|e| e.to_string())?;
            conn.execute_batch("CREATE INDEX scan_cache_used_at ON scan_cache (used_at)")
                .map_err(|e| e.to_string())?;
            {
                let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
                {
                    let mut stmt = tx.prepare(CACHE_PUT_SQL).map_err(|e| e.to_string())?;
                    for (k, v, sz) in salvaged {
                        stmt.execute(params![k, v, sz]).map_err(|e| e.to_string())?;
                    }
                }
                tx.commit().map_err(|e| e.to_string())?;
            }
            trim_cache_db(&conn, &tmp_path, max_bytes).map_err(|e| e.to_string())?;
        }
        let wal_path = with_sidecar(db_path, "-wal");
        if wal_path.exists() {
            match open_sqlite(db_path, 500) {
                Ok(source) => {
                    match source
                        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get::<_, String>(0))
                    {
                        Ok(mode) if mode == "delete" => {}
                        Ok(_) => return Err("scan cache is still in use".to_string()),
                        Err(e) if cache_is_corrupt(&e) => {}
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Err(e) if cache_is_corrupt(&e) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let _ = fs::remove_file(with_sidecar(db_path, suffix));
        }
        fs::rename(&tmp_path, db_path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn put_cache_entries(
    db_path: &Path,
    entries: &BTreeMap<String, String>,
    max_bytes: u64,
) -> Result<bool, SqliteError> {
    if !db_path.is_file() || cache_file_bytes(db_path) > max_bytes.saturating_mul(2) {
        return Ok(false);
    }
    let result = (|| -> rusqlite::Result<bool> {
        let conn = open_sqlite(db_path, 5000)?;
        let mut columns = FxHashSet::default();
        {
            let mut stmt = conn.prepare("PRAGMA table_info(scan_cache)")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get(1)?;
                columns.insert(name);
            }
        }
        if !columns.contains("used_at")
            || !columns.contains("sz")
            || cache_pragma_i64(&conn, "PRAGMA auto_vacuum")? != 2
        {
            return Ok(false);
        }
        let _ = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))?;
        conn.execute_batch("PRAGMA synchronous=NORMAL;")?;
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(CACHE_PUT_SQL)?;
            for (k, v) in entries {
                stmt.execute(params![k, v, cache_row_size(k, v)])?;
            }
        }
        tx.commit()?;
        Ok(true)
    })();
    match result {
        Ok(ready) => Ok(ready),
        Err(e) if cache_is_corrupt(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

fn cache_get_many(universe: &Universe, keys: &[String]) -> BTreeMap<String, String> {
    let mut seen = FxHashSet::default();
    let unique: Vec<&str> = keys
        .iter()
        .map(String::as_str)
        .filter(|k| seen.insert(*k))
        .collect();
    if unique.is_empty() {
        return BTreeMap::new();
    }
    let Some(common) = universe.git_common_dir() else {
        return BTreeMap::new();
    };
    let db_path = common.join(CACHE_DB);
    if !db_path.is_file() {
        return BTreeMap::new();
    }
    let Ok(keys_json) = serde_json::to_string(&unique) else {
        return BTreeMap::new();
    };
    let Ok(_lock) = open_cache_lock(&db_path, false) else {
        return BTreeMap::new();
    };
    let Ok(conn) = open_sqlite(&db_path, 500) else {
        return BTreeMap::new();
    };
    let modern = (|| -> rusqlite::Result<(BTreeMap<String, String>, Vec<String>)> {
        let mut stmt = conn.prepare(CACHE_GET_SQL)?;
        let mut rows = stmt.query(params![CACHE_TOUCH_INTERVAL_S, keys_json])?;
        let mut found = BTreeMap::new();
        let mut stale = Vec::new();
        while let Some(row) = rows.next()? {
            let k: String = row.get(0)?;
            let v: String = row.get(1)?;
            let touch: i64 = row.get(2)?;
            if touch != 0 {
                stale.push(k.clone());
            }
            found.insert(k, v);
        }
        Ok((found, stale))
    })();
    match modern {
        Ok((found, stale)) => {
            if !stale.is_empty()
                && let Ok(stale_json) = serde_json::to_string(&stale)
                && let Ok(tx) = conn.unchecked_transaction()
            {
                let _ = tx.execute(CACHE_TOUCH_SQL, params![stale_json]);
                let _ = tx.commit();
            }
            found
        }
        Err(_) => {
            let mut found = BTreeMap::new();
            if let Ok(mut stmt) = conn.prepare(CACHE_LEGACY_GET_SQL)
                && let Ok(mut rows) = stmt.query(params![keys_json])
            {
                while let Ok(Some(row)) = rows.next() {
                    if let (Ok(k), Ok(v)) = (row.get::<_, String>(0), row.get::<_, String>(1)) {
                        found.insert(k, v);
                    }
                }
            }
            found
        }
    }
}

fn cache_put_many(universe: &Universe, entries: &BTreeMap<String, String>) {
    if entries.is_empty() {
        return;
    }
    let Some(common) = universe.git_common_dir() else {
        return;
    };
    let db_path = common.join(CACHE_DB);
    let max_bytes = cache_max_bytes();
    let ready = {
        let Ok(_lock) = open_cache_lock(&db_path, false) else {
            return;
        };
        match put_cache_entries(&db_path, entries, max_bytes) {
            Ok(r) => r,
            Err(_) => return,
        }
    };
    if ready && cache_file_bytes(&db_path) <= max_bytes {
        return;
    }
    let Ok(_lock) = open_cache_lock(&db_path, true) else {
        return;
    };
    if !ready {
        let second = put_cache_entries(&db_path, entries, max_bytes).unwrap_or(false);
        if !second {
            if rebuild_cache_db(&db_path, max_bytes).is_err() {
                return;
            }
            let _ = put_cache_entries(&db_path, entries, max_bytes);
        }
    }
    if cache_file_bytes(&db_path) > max_bytes {
        if let Ok(conn) = open_sqlite(&db_path, 500) {
            let _ = conn.execute_batch("PRAGMA synchronous=NORMAL;");
            let _ = trim_cache_db(&conn, &db_path, max_bytes);
        }
        if cache_file_bytes(&db_path).saturating_mul(2) > max_bytes.saturating_mul(3) {
            let _ = rebuild_cache_db(&db_path, max_bytes);
        }
    }
}

fn cache_items(universe: &Universe, prefix: &str) -> BTreeMap<String, String> {
    let Some(common) = universe.git_common_dir() else {
        return BTreeMap::new();
    };
    let db_path = common.join(CACHE_DB);
    if !db_path.is_file() {
        return BTreeMap::new();
    }
    let Ok(_lock) = open_cache_lock(&db_path, false) else {
        return BTreeMap::new();
    };
    let Ok(conn) = open_sqlite(&db_path, 5000) else {
        return BTreeMap::new();
    };
    let Ok(mut stmt) = conn.prepare(CACHE_LIST_SQL) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    let plen = prefix.chars().count() as i64;
    if let Ok(mut rows) = stmt.query(params![plen, prefix]) {
        while let Ok(Some(row)) = rows.next() {
            if let (Ok(k), Ok(v)) = (row.get::<_, String>(0), row.get::<_, String>(1)) {
                out.insert(k, v);
            }
        }
    }
    out
}

fn cache_delete_many(universe: &Universe, keys: &[String]) {
    if keys.is_empty() {
        return;
    }
    let Some(common) = universe.git_common_dir() else {
        return;
    };
    let db_path = common.join(CACHE_DB);
    if !db_path.is_file() {
        return;
    }
    let Ok(_lock) = open_cache_lock(&db_path, false) else {
        return;
    };
    let Ok(conn) = open_sqlite(&db_path, 5000) else {
        return;
    };
    let deleted = (|| -> rusqlite::Result<()> {
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(CACHE_DELETE_SQL)?;
            for key in keys {
                stmt.execute(params![key])?;
            }
        }
        tx.commit()
    })();
    if deleted.is_err() {
        return;
    }
    if let (Ok(free), Ok(page_size)) = (
        cache_pragma_i64(&conn, "PRAGMA freelist_count"),
        cache_pragma_i64(&conn, "PRAGMA page_size"),
    ) && free.saturating_mul(page_size) >= MIB as i64
    {
        let _ = reclaim_cache_pages(&conn);
    }
}

// ---------------------------------------------------------------------------
// Working-tree digests & non-git file listing
// ---------------------------------------------------------------------------

fn regular_paths<I: IntoIterator<Item = String>>(root: &Path, names: I) -> FxHashSet<String> {
    let mut links: FxHashMap<String, bool> = FxHashMap::default();
    let mut kept = FxHashSet::default();
    for name in names {
        let full = root.join(&name);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let dir = rpartition_slash(&name).0;
        if link_free(root, dir, &mut links) {
            kept.insert(name);
        }
    }
    kept
}

fn link_free(root: &Path, dir: &str, memo: &mut FxHashMap<String, bool>) -> bool {
    if dir.is_empty() {
        return true;
    }
    if let Some(&cached) = memo.get(dir) {
        return cached;
    }
    let parent = rpartition_slash(dir).0;
    let parent_ok = link_free(root, parent, memo);
    let ok = parent_ok
        && fs::symlink_metadata(root.join(dir))
            .map(|m| !m.file_type().is_symlink())
            .unwrap_or(false);
    memo.insert(dir.to_string(), ok);
    ok
}

fn working_tree_digests(universe: &Universe) -> BTreeMap<String, String> {
    let Ok(staged) = universe.run_git(&["ls-files", "-s", "-z"]) else {
        return BTreeMap::new();
    };
    let Ok(modified) = universe.run_git(&["diff-files", "--name-only", "-z"]) else {
        return BTreeMap::new();
    };
    let mut dirty: FxHashSet<String> = FxHashSet::default();
    for raw in modified.split(|&b| b == 0) {
        if !raw.is_empty()
            && let Ok(s) = std::str::from_utf8(raw)
        {
            dirty.insert(s.to_string());
        }
    }
    let mut digests = BTreeMap::new();
    for record in staged.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let Ok(meta) = std::str::from_utf8(&record[..tab]) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(&record[tab + 1..]) else {
            continue;
        };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() == 3 && parts[2] == "0" {
            digests.insert(path.to_string(), format!("git:{}", parts[1]));
        } else {
            dirty.insert(path.to_string());
        }
    }
    for path in dirty {
        match fs::read(universe.root.join(&path)) {
            Ok(data) => {
                digests.insert(path, format!("raw:{}", sha256_hex(&data)));
            }
            Err(_) => {
                digests.remove(&path);
            }
        }
    }
    digests
}

fn git_test_digests(universe: &Universe) -> BTreeMap<String, String> {
    let mut digests = working_tree_digests(universe);
    if let Ok(others) = universe.run_git(&["ls-files", "--others", "--exclude-standard", "-z"]) {
        for raw in others.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let rel = String::from_utf8_lossy(raw).into_owned();
            if (rel.ends_with(".py") || is_test_config_file(&rel))
                && let Ok(data) = fs::read(universe.root.join(&rel))
            {
                digests.insert(rel, format!("raw:{}", sha256_hex(&data)));
            }
        }
    }
    let regular = regular_paths(&universe.root, digests.keys().cloned().collect::<Vec<_>>());
    digests.retain(|k, _| regular.contains(k));
    digests
}

fn walk_non_git_files(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![(String::new(), root.to_path_buf())];
    while let Some((rel_dir, abs_dir)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&abs_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if SKIP_WALK_DIRS.contains(&name.as_str()) {
                continue;
            }
            if name.starts_with('.') && name != ".python-version" {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            if ft.is_dir() {
                stack.push((rel, entry.path()));
            } else if ft.is_file() {
                found.push(rel);
            }
        }
    }
    found.sort();
    found
}

// ---------------------------------------------------------------------------
// Test graph model
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ModuleTable {
    files_by_module: FxHashMap<String, String>,
    kinds_by_module: FxHashMap<String, &'static str>,
}

impl ModuleTable {
    fn build(python_files: &[String], top_packages: &BTreeSet<String>) -> Self {
        let mut files = FxHashMap::default();
        let mut kinds = FxHashMap::default();
        for rel in python_files {
            let top = first_segment(rel);
            if !top_packages.contains(top) && rel != "conftest.py" {
                continue;
            }
            let parts: Vec<&str> = rel.split('/').collect();
            for depth in 1..parts.len() {
                let pkg = parts[..depth].join(".");
                kinds.entry(pkg).or_insert("namespace");
            }
            if rel.ends_with("/__init__.py") {
                let dotted = parts[..parts.len() - 1].join(".");
                files.insert(dotted.clone(), rel.clone());
                kinds.insert(dotted, "package");
            } else if let Some(stem) = rel.strip_suffix(".py") {
                let dotted = stem.replace('/', ".");
                files.entry(dotted.clone()).or_insert_with(|| rel.clone());
                kinds.entry(dotted).or_insert("module");
            }
        }
        Self {
            files_by_module: files,
            kinds_by_module: kinds,
        }
    }

    fn file(&self, dotted: &str) -> Option<&str> {
        self.files_by_module.get(dotted).map(String::as_str)
    }

    fn kind(&self, dotted: &str) -> Option<&'static str> {
        self.kinds_by_module.get(dotted).copied()
    }

    fn resolve_prefix(&self, dotted: &str, top_packages: &BTreeSet<String>) -> Option<String> {
        let parts: Vec<&str> = dotted.split('.').collect();
        let first = parts.first()?;
        if !top_packages.contains(*first) {
            return None;
        }
        for end in (1..=parts.len()).rev() {
            let candidate = parts[..end].join(".");
            if self.kinds_by_module.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn module_files(&self, dotted: &str, top_packages: &BTreeSet<String>) -> Vec<String> {
        let parts: Vec<&str> = dotted.split('.').collect();
        let Some(first) = parts.first() else {
            return Vec::new();
        };
        if !top_packages.contains(*first) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for end in 1..parts.len() {
            let pkg = parts[..end].join(".");
            if let Some(init_file) = self.files_by_module.get(&pkg)
                && init_file.ends_with("/__init__.py")
            {
                out.push(init_file.clone());
            }
        }
        if let Some(leaf) = self.files_by_module.get(dotted)
            && !out.contains(leaf)
        {
            out.push(leaf.clone());
        }
        out
    }
}

type FromImport = (u32, String, Vec<(String, String)>);

#[derive(Clone)]
struct RawFileTestFacts {
    path: String,
    direct_imports: Vec<String>,
    from_imports: Vec<FromImport>,
    dynamic_modules: Vec<String>,
    anchored_resources: Vec<String>,
    fixtures: Vec<(String, bool, Vec<String>)>,
    test_requests: Vec<String>,
    markers: Vec<String>,
    plugins: Vec<String>,
    unknown_sites: Vec<(usize, String, String)>,
    flags: i64,
}

#[derive(Clone)]
struct FileTestFacts {
    imports: Vec<String>,
    resources: Vec<String>,
    reexports: Vec<(String, String)>,
    fixtures: Vec<(String, bool, Vec<String>)>,
    test_requests: Vec<String>,
    markers: Vec<String>,
    plugins: Vec<String>,
    unknown_sites: Vec<(usize, String, String)>,
    flags: i64,
}

#[derive(Default, Clone)]
struct TestGraphPolicy {
    native_fixtures: BTreeSet<String>,
    native_markers: BTreeSet<String>,
    native_modules: BTreeSet<String>,
    pytester_native_tokens: Vec<String>,
    tree_scan_pins: BTreeSet<String>,
    global_files: BTreeSet<String>,
    global_prefixes: Vec<String>,
    frontend_prefixes: Vec<String>,
    excluded_prefixes: Vec<String>,
    doc_dirs: BTreeSet<String>,
    doc_excluded_roots: BTreeSet<String>,
    doc_excluded_names: BTreeSet<String>,
}

impl TestGraphPolicy {
    fn from_policy_text(policy_text: Option<&str>) -> Self {
        let Ok(doc) = toml::from_str::<toml::Value>(policy_text.unwrap_or("")) else {
            return Self::default();
        };
        let Some(table) = doc.get("test-graph").and_then(toml::Value::as_table) else {
            return Self::default();
        };
        let names = |key: &str| -> Vec<String> {
            table
                .get(key)
                .and_then(toml::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            native_fixtures: names("native-fixtures").into_iter().collect(),
            native_markers: names("native-markers").into_iter().collect(),
            native_modules: names("native-modules").into_iter().collect(),
            pytester_native_tokens: names("pytester-native-tokens"),
            tree_scan_pins: names("tree-scan-pins").into_iter().collect(),
            global_files: names("global-files").into_iter().collect(),
            global_prefixes: names("global-prefixes"),
            frontend_prefixes: names("frontend-prefixes"),
            excluded_prefixes: names("excluded-prefixes"),
            doc_dirs: names("doc-dirs").into_iter().collect(),
            doc_excluded_roots: names("doc-excluded-roots").into_iter().collect(),
            doc_excluded_names: names("doc-excluded-names").into_iter().collect(),
        }
    }
}

struct TestCheckout {
    python_files: Vec<String>,
    all_files: std::sync::Arc<BTreeSet<String>>,
    top_packages: BTreeSet<String>,
    test_dirs: BTreeSet<String>,
    collectable: BTreeSet<String>,
    conftests: BTreeSet<String>,
    global_files: BTreeSet<String>,
    path_scopes: Vec<(String, String, Vec<String>)>,
    policy_loads: Vec<(String, Vec<String>)>,
    policy_external: BTreeSet<String>,
    native_spawners: BTreeSet<String>,
    graph: TestGraphPolicy,
}

struct TestGraphState {
    checkout: TestCheckout,
    facts: BTreeMap<String, FileTestFacts>,
    digests: BTreeMap<String, String>,
}

struct TestLanes {
    static_tests: BTreeSet<String>,
    native_tests: BTreeSet<String>,
    reasons: Vec<(String, String)>,
}

impl TestLanes {
    fn encode(&self) -> String {
        let mut out = String::from("{\"static\":[");
        for (i, s) in self.static_tests.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&py_json_str(s));
        }
        out.push_str("],\"native\":[");
        for (i, s) in self.native_tests.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&py_json_str(s));
        }
        out.push_str("],\"reasons\":[");
        for (i, (t, r)) in self.reasons.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('[');
            out.push_str(&py_json_str(t));
            out.push(',');
            out.push_str(&py_json_str(r));
            out.push(']');
        }
        out.push_str("]}");
        out
    }

    fn decode(raw: &str) -> Option<Self> {
        let val: serde_json::Value = serde_json::from_str(raw).ok()?;
        let obj = val.as_object()?;
        let static_tests = json_str_list(obj.get("static")?)?.into_iter().collect();
        let native_tests = json_str_list(obj.get("native")?)?.into_iter().collect();
        let reasons_raw = obj.get("reasons")?.as_array()?;
        let mut reasons = Vec::new();
        for pair in reasons_raw {
            if let Some(arr) = pair.as_array()
                && arr.len() == 2
                && let (Some(t), Some(r)) = (arr[0].as_str(), arr[1].as_str())
            {
                reasons.push((t.to_string(), r.to_string()));
            }
        }
        Some(Self {
            static_tests,
            native_tests,
            reasons,
        })
    }
}

struct TestSelection {
    decision: String,
    reason: String,
    tests: Vec<String>,
    diagnostics: Vec<String>,
}

fn json_str_list(val: &serde_json::Value) -> Option<Vec<String>> {
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_string());
    }
    Some(out)
}

fn json_exact_i64(val: &serde_json::Value) -> Option<i64> {
    if val.is_boolean() {
        return None;
    }
    val.as_i64()
}

fn encode_raw_facts(f: &RawFileTestFacts) -> String {
    let mut out = String::from("{\"p\":");
    out.push_str(&py_json_str(&f.path));
    let push_str_arr = |out: &mut String, key: &str, items: &[String]| {
        out.push_str(key);
        out.push('[');
        for (i, s) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&py_json_str(s));
        }
        out.push(']');
    };
    push_str_arr(&mut out, ",\"di\":", &f.direct_imports);
    out.push_str(",\"fi\":[");
    for (i, (lvl, mod_name, pairs)) in f.from_imports.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{lvl},{},[", py_json_str(mod_name));
        for (j, (orig, bound)) in pairs.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push('[');
            out.push_str(&py_json_str(orig));
            out.push(',');
            out.push_str(&py_json_str(bound));
            out.push(']');
        }
        out.push_str("]]");
    }
    out.push(']');
    push_str_arr(&mut out, ",\"dm\":", &f.dynamic_modules);
    push_str_arr(&mut out, ",\"ar\":", &f.anchored_resources);
    out.push_str(",\"fx\":[");
    for (i, (name, auto, reqs)) in f.fixtures.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "[{},{},[",
            py_json_str(name),
            if *auto { "true" } else { "false" }
        );
        for (j, req) in reqs.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            out.push_str(&py_json_str(req));
        }
        out.push_str("]]");
    }
    out.push(']');
    push_str_arr(&mut out, ",\"tr\":", &f.test_requests);
    push_str_arr(&mut out, ",\"mk\":", &f.markers);
    push_str_arr(&mut out, ",\"pl\":", &f.plugins);
    out.push_str(",\"uk\":[");
    for (i, (ln, rsn, expr)) in f.unknown_sites.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "[{ln},{},{}]", py_json_str(rsn), py_json_str(expr));
    }
    let _ = write!(out, "],\"fl\":{}}}", f.flags);
    out
}

fn decode_raw_facts(payload: &str) -> Option<RawFileTestFacts> {
    let val: serde_json::Value = serde_json::from_str(payload).ok()?;
    let obj = val.as_object()?;
    let path = obj.get("p")?.as_str()?.to_string();
    let direct_imports = json_str_list(obj.get("di")?)?;
    let fi_raw = obj.get("fi")?.as_array()?;
    let mut from_imports = Vec::new();
    for item in fi_raw {
        if let Some(arr) = item.as_array()
            && arr.len() == 3
            && let Some(lvl) = json_exact_i64(&arr[0])
            && lvl >= 0
            && let Some(mod_name) = arr[1].as_str()
            && let Some(pairs_raw) = arr[2].as_array()
        {
            let mut pairs = Vec::new();
            for pair in pairs_raw {
                if let Some(p) = pair.as_array()
                    && p.len() == 2
                    && let (Some(a), Some(b)) = (p[0].as_str(), p[1].as_str())
                {
                    pairs.push((a.to_string(), b.to_string()));
                }
            }
            from_imports.push((lvl as u32, mod_name.to_string(), pairs));
        }
    }
    let dynamic_modules = json_str_list(obj.get("dm")?)?;
    let anchored_resources = json_str_list(obj.get("ar")?)?;
    let fx_raw = obj.get("fx")?.as_array()?;
    let mut fixtures = Vec::new();
    for item in fx_raw {
        if let Some(arr) = item.as_array()
            && arr.len() == 3
            && let (Some(name), Some(auto), Some(reqs)) =
                (arr[0].as_str(), arr[1].as_bool(), json_str_list(&arr[2]))
        {
            fixtures.push((name.to_string(), auto, reqs));
        }
    }
    let test_requests = json_str_list(obj.get("tr")?)?;
    let markers = json_str_list(obj.get("mk")?)?;
    let plugins = json_str_list(obj.get("pl")?)?;
    let uk_raw = obj.get("uk")?.as_array()?;
    let mut unknown_sites = Vec::new();
    for item in uk_raw {
        if let Some(arr) = item.as_array()
            && arr.len() == 3
            && let (Some(ln), Some(rsn), Some(expr)) =
                (json_exact_i64(&arr[0]), arr[1].as_str(), arr[2].as_str())
            && ln >= 0
        {
            unknown_sites.push((ln as usize, rsn.to_string(), expr.to_string()));
        }
    }
    let flags = json_exact_i64(obj.get("fl")?)?;
    Some(RawFileTestFacts {
        path,
        direct_imports,
        from_imports,
        dynamic_modules,
        anchored_resources,
        fixtures,
        test_requests,
        markers,
        plugins,
        unknown_sites,
        flags,
    })
}

// ---------------------------------------------------------------------------
// Python AST fact scanner (parity with meizel/test_graph/scan_facts.py)
// ---------------------------------------------------------------------------

struct FactsCollector {
    path: String,
    direct_imports: BTreeSet<String>,
    from_imports: Vec<FromImport>,
    dynamic_modules: BTreeSet<String>,
    anchored_resources: BTreeSet<String>,
    fixtures: BTreeMap<String, (bool, Vec<String>)>,
    test_requests: BTreeSet<String>,
    markers: BTreeSet<String>,
    plugins: Vec<String>,
    unknown_sites: Vec<(usize, String, String)>,
    root_vars: FxHashMap<String, String>,
    tmp_names: FxHashSet<String>,
}

fn call_name(func: &ast::Expr) -> String {
    match func {
        ast::Expr::Name(n) => n.id.to_string(),
        ast::Expr::Attribute(a) => match &*a.value {
            ast::Expr::Name(inner) => format!("{}.{}", inner.id, a.attr),
            ast::Expr::Attribute(inner) => match &*inner.value {
                ast::Expr::Name(root) => format!("{}.{}.{}", root.id, inner.attr, a.attr),
                _ => String::new(),
            },
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn is_ast_constant(expr: &ast::Expr) -> bool {
    matches!(
        expr,
        ast::Expr::StringLiteral(_)
            | ast::Expr::BytesLiteral(_)
            | ast::Expr::NumberLiteral(_)
            | ast::Expr::BooleanLiteral(_)
            | ast::Expr::NoneLiteral(_)
            | ast::Expr::EllipsisLiteral(_)
    )
}

fn is_literal_value(expr: &ast::Expr) -> bool {
    match expr {
        e if is_ast_constant(e) => true,
        ast::Expr::UnaryOp(u) if matches!(u.op, ast::UnaryOp::UAdd | ast::UnaryOp::USub) => {
            matches!(&*u.operand, ast::Expr::NumberLiteral(_))
        }
        ast::Expr::List(l) => l.elts.iter().all(is_literal_value),
        ast::Expr::Tuple(t) => t.elts.iter().all(is_literal_value),
        ast::Expr::Set(s) => s.elts.iter().all(is_literal_value),
        ast::Expr::Dict(d) => d.items.iter().all(|item| {
            item.key.as_ref().is_some_and(is_literal_value) && is_literal_value(&item.value)
        }),
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add | ast::Operator::Sub) => {
            matches!(&*b.left, ast::Expr::NumberLiteral(_))
                && matches!(&*b.right, ast::Expr::NumberLiteral(_))
        }
        _ => false,
    }
}

fn unparse_expr(expr: &ast::Expr) -> String {
    match expr {
        ast::Expr::Name(n) => n.id.to_string(),
        ast::Expr::Attribute(a) => format!("{}.{}", unparse_expr(&a.value), a.attr),
        ast::Expr::StringLiteral(s) => crate::model::py_repr(s.value.to_str()),
        ast::Expr::NumberLiteral(n) => match &n.value {
            ast::Number::Int(i) => i.to_string(),
            ast::Number::Float(f) => f.to_string(),
            ast::Number::Complex { real, imag } => format!("{real}+{imag}j"),
        },
        ast::Expr::BooleanLiteral(b) => if b.value { "True" } else { "False" }.to_string(),
        ast::Expr::NoneLiteral(_) => "None".to_string(),
        ast::Expr::EllipsisLiteral(_) => "...".to_string(),
        ast::Expr::Call(c) => {
            let mut parts: Vec<String> = c.arguments.args.iter().map(unparse_expr).collect();
            for kw in &c.arguments.keywords {
                match &kw.arg {
                    Some(name) => parts.push(format!("{name}={}", unparse_expr(&kw.value))),
                    None => parts.push(format!("**{}", unparse_expr(&kw.value))),
                }
            }
            format!("{}({})", unparse_expr(&c.func), parts.join(", "))
        }
        ast::Expr::Subscript(s) => {
            format!("{}[{}]", unparse_expr(&s.value), unparse_expr(&s.slice))
        }
        ast::Expr::List(l) => format!(
            "[{}]",
            l.elts
                .iter()
                .map(unparse_expr)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ast::Expr::Tuple(t) => {
            if t.elts.len() == 1 {
                format!("({},)", unparse_expr(&t.elts[0]))
            } else {
                format!(
                    "({})",
                    t.elts
                        .iter()
                        .map(unparse_expr)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
        ast::Expr::Set(s) => format!(
            "{{{}}}",
            s.elts
                .iter()
                .map(unparse_expr)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ast::Expr::UnaryOp(u) => {
            let op = match u.op {
                ast::UnaryOp::Invert => "~",
                ast::UnaryOp::Not => "not ",
                ast::UnaryOp::UAdd => "+",
                ast::UnaryOp::USub => "-",
            };
            format!("{op}{}", unparse_expr(&u.operand))
        }
        ast::Expr::BinOp(b) => {
            let op = match b.op {
                ast::Operator::Add => "+",
                ast::Operator::Sub => "-",
                ast::Operator::Mult => "*",
                ast::Operator::Div => "/",
                ast::Operator::Mod => "%",
                ast::Operator::BitOr => "|",
                _ => "?",
            };
            format!("{} {op} {}", unparse_expr(&b.left), unparse_expr(&b.right))
        }
        _ => crate::py_purity::unparse_compact(expr),
    }
}

fn is_docstring_stmt(stmt: &ast::Stmt) -> bool {
    matches!(
        stmt,
        ast::Stmt::Expr(e) if matches!(&*e.value, ast::Expr::StringLiteral(_))
    )
}

fn is_dunder_all_assign(stmt: &ast::Stmt) -> bool {
    let ast::Stmt::Assign(a) = stmt else {
        return false;
    };
    if a.targets.len() != 1 {
        return false;
    }
    if !matches!(&a.targets[0], ast::Expr::Name(n) if n.id.as_str() == "__all__") {
        return false;
    }
    match &*a.value {
        ast::Expr::List(l) => l.elts.iter().all(is_ast_constant),
        ast::Expr::Tuple(t) => t.elts.iter().all(is_ast_constant),
        _ => false,
    }
}

fn is_import_only_module(suite: &[ast::Stmt]) -> bool {
    if suite.is_empty() {
        return false;
    }
    for (index, stmt) in suite.iter().enumerate() {
        if index == 0 && is_docstring_stmt(stmt) {
            continue;
        }
        if matches!(stmt, ast::Stmt::Import(_) | ast::Stmt::ImportFrom(_))
            || is_dunder_all_assign(stmt)
        {
            continue;
        }
        return false;
    }
    true
}

fn extract_mark(
    expr: &ast::Expr,
    marks: &mut BTreeSet<String>,
    usefixtures: &mut BTreeSet<String>,
) {
    match expr {
        ast::Expr::Call(c) => {
            let name = call_name(&c.func);
            if name == "pytest.mark.usefixtures" || name == "mark.usefixtures" {
                for arg in &c.arguments.args {
                    if let ast::Expr::StringLiteral(s) = arg {
                        usefixtures.insert(s.value.to_str().to_string());
                    }
                }
            }
            extract_mark(&c.func, marks, usefixtures);
        }
        ast::Expr::Attribute(a) => {
            let is_mark = match &*a.value {
                ast::Expr::Attribute(inner) => inner.attr.as_str() == "mark",
                ast::Expr::Name(inner) => inner.id.as_str() == "mark",
                _ => false,
            };
            if is_mark {
                marks.insert(a.attr.to_string());
            }
        }
        ast::Expr::List(l) => {
            for elt in &l.elts {
                extract_mark(elt, marks, usefixtures);
            }
        }
        ast::Expr::Tuple(t) => {
            for elt in &t.elts {
                extract_mark(elt, marks, usefixtures);
            }
        }
        ast::Expr::Set(s) => {
            for elt in &s.elts {
                extract_mark(elt, marks, usefixtures);
            }
        }
        _ => {}
    }
}

fn decorator_tail_name(deco: &ast::Expr) -> &str {
    let target = match deco {
        ast::Expr::Call(c) => &*c.func,
        other => other,
    };
    match target {
        ast::Expr::Attribute(a) => a.attr.as_str(),
        ast::Expr::Name(n) => n.id.as_str(),
        _ => "",
    }
}

fn parametrize_arg_names(first: &ast::Expr) -> Vec<String> {
    match first {
        ast::Expr::StringLiteral(s) => s
            .value
            .to_str()
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        ast::Expr::List(l) => l
            .elts
            .iter()
            .filter_map(|e| match e {
                ast::Expr::StringLiteral(s) => Some(s.value.to_str().to_string()),
                _ => None,
            })
            .collect(),
        ast::Expr::Tuple(t) => t
            .elts
            .iter()
            .filter_map(|e| match e {
                ast::Expr::StringLiteral(s) => Some(s.value.to_str().to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn constant_str_values(expr: &ast::Expr) -> Option<Vec<String>> {
    let elts = match expr {
        ast::Expr::List(l) => &l.elts,
        ast::Expr::Tuple(t) => &t.elts,
        _ => return None,
    };
    if elts.is_empty() {
        return None;
    }
    let mut vals = Vec::with_capacity(elts.len());
    for elt in elts {
        if let ast::Expr::StringLiteral(s) = elt {
            vals.push(s.value.to_str().to_string());
        } else {
            return None;
        }
    }
    Some(vals)
}

fn has_truthy_indirect(keywords: &[ast::Keyword]) -> bool {
    keywords.iter().any(|kw| {
        kw.arg.as_deref() == Some("indirect")
            && !matches!(&kw.value, ast::Expr::BooleanLiteral(b) if !b.value)
    })
}

fn extract_parametrize_map(
    decorators: &[ast::Decorator],
) -> (FxHashSet<String>, FxHashMap<String, Vec<String>>) {
    let mut direct_params = FxHashSet::default();
    let mut finite_strings = FxHashMap::default();
    for deco in decorators {
        let ast::Expr::Call(c) = &deco.expression else {
            continue;
        };
        if decorator_tail_name(&deco.expression) != "parametrize" {
            continue;
        }
        if c.arguments.args.is_empty() || has_truthy_indirect(&c.arguments.keywords) {
            continue;
        }
        let names = parametrize_arg_names(&c.arguments.args[0]);
        for name in &names {
            direct_params.insert(name.clone());
        }
        if names.len() == 1
            && c.arguments.args.len() >= 2
            && let Some(vals) = constant_str_values(&c.arguments.args[1])
        {
            finite_strings.insert(names[0].clone(), vals);
        }
    }
    (direct_params, finite_strings)
}

fn count_injected_patch_args(decorators: &[ast::Decorator]) -> usize {
    let mut injected = 0usize;
    for deco in decorators {
        let ast::Expr::Call(c) = &deco.expression else {
            continue;
        };
        let cname = call_name(&c.func);
        if c.arguments
            .keywords
            .iter()
            .any(|kw| kw.arg.as_deref() == Some("new"))
        {
            continue;
        }
        if (cname.ends_with("patch") && c.arguments.args.len() < 2)
            || (cname.ends_with("patch.object") && c.arguments.args.len() < 3)
        {
            injected += 1;
        }
    }
    injected
}

fn param_fixtures(f: &ast::StmtFunctionDef, excluded: &FxHashSet<String>) -> Vec<String> {
    let mut params: Vec<String> = f
        .parameters
        .posonlyargs
        .iter()
        .chain(f.parameters.args.iter())
        .chain(f.parameters.kwonlyargs.iter())
        .filter(|p| p.default.is_none())
        .map(|p| p.parameter.name.to_string())
        .collect();
    if let Some(first) = params.first()
        && (first == "self" || first == "cls")
    {
        params.remove(0);
    }
    let injected = count_injected_patch_args(&f.decorator_list);
    params
        .into_iter()
        .skip(injected)
        .filter(|p| !excluded.contains(p))
        .collect()
}

fn expand_fstring(
    fstr: &ast::ExprFString,
    env: &FxHashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let mut prefixes = vec![String::new()];
    for part in fstr.value.as_slice() {
        match part {
            ast::FStringPart::Literal(lit) => {
                let text = lit.value.as_ref();
                for p in &mut prefixes {
                    p.push_str(text);
                }
            }
            ast::FStringPart::FString(fs) => {
                for elt in fs.elements.iter() {
                    match elt {
                        ast::InterpolatedStringElement::Literal(lit) => {
                            for p in &mut prefixes {
                                p.push_str(&lit.value);
                            }
                        }
                        ast::InterpolatedStringElement::Interpolation(fe) => {
                            if !matches!(fe.conversion, ast::ConversionFlag::None)
                                || fe.format_spec.is_some()
                            {
                                return None;
                            }
                            let ast::Expr::Name(n) = &*fe.expression else {
                                return None;
                            };
                            let choices = env.get(n.id.as_str())?;
                            let mut next = Vec::with_capacity(prefixes.len() * choices.len());
                            for p in &prefixes {
                                for c in choices {
                                    next.push(format!("{p}{c}"));
                                }
                            }
                            prefixes = next;
                        }
                    }
                }
            }
        }
    }
    Some(prefixes)
}

struct InlineImportFinder {
    found: Vec<String>,
}

impl<'a> Visitor<'a> for InlineImportFinder {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    self.found.push(alias.name.to_string());
                }
            }
            ast::Stmt::ImportFrom(imp) => {
                if imp.level == 0
                    && let Some(ref module) = imp.module
                {
                    let mod_name = module.as_str();
                    self.found.push(mod_name.to_string());
                    for alias in &imp.names {
                        if alias.name.as_str() != "*" {
                            self.found.push(format!("{mod_name}.{}", alias.name));
                        }
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

fn parse_inline_imports(code: &str) -> Vec<String> {
    if code.contains('\0') {
        return Vec::new();
    }
    let Ok(parsed) = parse_module(code) else {
        return Vec::new();
    };
    let mut finder = InlineImportFinder { found: Vec::new() };
    for stmt in parsed.suite() {
        finder.visit_stmt(stmt);
    }
    finder.found
}

fn is_dunder_file_path(expr: &ast::Expr) -> bool {
    let curr = match expr {
        ast::Expr::Call(c) if matches!(&*c.func, ast::Expr::Attribute(a) if a.attr.as_str() == "resolve") =>
        {
            let ast::Expr::Attribute(a) = &*c.func else {
                return false;
            };
            &*a.value
        }
        other => other,
    };
    let ast::Expr::Call(c) = curr else {
        return false;
    };
    let cname = call_name(&c.func);
    (cname == "Path" || cname == "pathlib.Path")
        && c.arguments.args.len() == 1
        && matches!(&c.arguments.args[0], ast::Expr::Name(n) if n.id.as_str() == "__file__")
}

fn resolve_file_parents_anchor(path: &str, expr: &ast::Expr) -> Option<String> {
    let mut parts: Vec<&str> = path.split('/').collect();
    if !parts.is_empty() {
        parts.pop();
    }
    let ast::Expr::Subscript(s) = expr else {
        return None;
    };
    let ast::Expr::Attribute(a) = &*s.value else {
        return None;
    };
    if a.attr.as_str() != "parents" {
        return None;
    }
    let ast::Expr::NumberLiteral(nl) = &*s.slice else {
        return None;
    };
    let ast::Number::Int(int) = &nl.value else {
        return None;
    };
    let idx = int.as_usize()?;
    if is_dunder_file_path(&a.value) && idx <= parts.len() {
        Some(parts[..parts.len() - idx].join("/"))
    } else {
        None
    }
}

fn resolve_anchored_path(expr: &ast::Expr, roots: &FxHashMap<String, String>) -> Option<String> {
    match expr {
        ast::Expr::Name(n) => roots.get(n.id.as_str()).cloned(),
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Div) => {
            let ast::Expr::StringLiteral(s) = &*b.right else {
                return None;
            };
            let left = resolve_anchored_path(&b.left, roots)?;
            let seg = s.value.to_str().trim_matches('/');
            if seg.is_empty() {
                Some(left)
            } else if left.is_empty() {
                Some(seg.to_string())
            } else {
                Some(format!("{left}/{seg}"))
            }
        }
        _ => None,
    }
}

fn record_plugins(expr: &ast::Expr, lineno: usize, collector: &mut FactsCollector) -> i64 {
    match expr {
        ast::Expr::StringLiteral(s) => {
            collector.plugins.push(s.value.to_str().to_string());
            0
        }
        ast::Expr::List(l) => record_plugins_seq(&l.elts, expr, lineno, collector),
        ast::Expr::Tuple(t) => record_plugins_seq(&t.elts, expr, lineno, collector),
        _ if is_literal_value(expr) => {
            collector.unknown_sites.push((
                lineno,
                "non-string pytest_plugins".to_string(),
                unparse_expr(expr),
            ));
            FACT_DYNAMIC_IMPORT
        }
        _ => {
            collector.unknown_sites.push((
                lineno,
                "non-literal pytest_plugins".to_string(),
                unparse_expr(expr),
            ));
            FACT_DYNAMIC_IMPORT
        }
    }
}

fn record_plugins_seq(
    elts: &[ast::Expr],
    whole: &ast::Expr,
    lineno: usize,
    collector: &mut FactsCollector,
) -> i64 {
    if elts
        .iter()
        .all(|e| matches!(e, ast::Expr::StringLiteral(_)))
    {
        for elt in elts {
            if let ast::Expr::StringLiteral(s) = elt {
                collector.plugins.push(s.value.to_str().to_string());
            }
        }
        0
    } else if elts.iter().all(is_literal_value) {
        collector.unknown_sites.push((
            lineno,
            "non-string pytest_plugins".to_string(),
            unparse_expr(whole),
        ));
        FACT_DYNAMIC_IMPORT
    } else {
        collector.unknown_sites.push((
            lineno,
            "non-literal pytest_plugins".to_string(),
            unparse_expr(whole),
        ));
        FACT_DYNAMIC_IMPORT
    }
}

fn scan_module_globals(
    suite: &[ast::Stmt],
    line_index: &LineIndex,
    collector: &mut FactsCollector,
) -> i64 {
    let mut flags = 0;
    let mut mod_usefx = BTreeSet::new();
    for stmt in suite {
        let (targets, val, lineno): (Vec<&ast::Expr>, &ast::Expr, usize) = match stmt {
            ast::Stmt::Assign(a) => (
                a.targets.iter().collect(),
                &a.value,
                line_index.line_index(a.range.start()).get(),
            ),
            ast::Stmt::AnnAssign(a) => {
                let Some(ref v) = a.value else {
                    continue;
                };
                (
                    vec![&*a.target],
                    v,
                    line_index.line_index(a.range.start()).get(),
                )
            }
            _ => continue,
        };
        for target in targets {
            let ast::Expr::Name(n) = target else {
                continue;
            };
            if let Some(anchor) = resolve_file_parents_anchor(&collector.path, val) {
                collector.root_vars.insert(n.id.to_string(), anchor);
            }
            if n.id.as_str() == "pytestmark" {
                extract_mark(val, &mut collector.markers, &mut mod_usefx);
            } else if n.id.as_str() == "pytest_plugins" {
                flags |= record_plugins(val, lineno, collector);
            }
        }
    }
    collector.test_requests.extend(mod_usefx);
    flags
}

fn parse_fixture_keywords(keywords: &[ast::Keyword], default_name: &str) -> (bool, String) {
    let mut autouse = false;
    let mut fx_name = default_name.to_string();
    for kw in keywords {
        match kw.arg.as_deref() {
            Some("autouse")
                if !is_ast_constant(&kw.value)
                    || matches!(&kw.value, ast::Expr::BooleanLiteral(b) if b.value) =>
            {
                autouse = true;
            }
            Some("name") => {
                if let ast::Expr::StringLiteral(s) = &kw.value {
                    fx_name = s.value.to_str().to_string();
                }
            }
            _ => {}
        }
    }
    (autouse, fx_name)
}

fn inspect_fixture_decorators(
    decorators: &[ast::Decorator],
    default_name: &str,
    fn_marks: &mut BTreeSet<String>,
    fn_usefx: &mut BTreeSet<String>,
) -> (bool, bool, String) {
    let mut is_fixture = false;
    let mut autouse = false;
    let mut fx_name = default_name.to_string();
    for deco in decorators {
        extract_mark(&deco.expression, fn_marks, fn_usefx);
        if decorator_tail_name(&deco.expression) != "fixture" {
            continue;
        }
        is_fixture = true;
        if let ast::Expr::Call(c) = &deco.expression {
            let (call_auto, new_name) = parse_fixture_keywords(&c.arguments.keywords, &fx_name);
            fx_name = new_name;
            autouse = autouse || call_auto;
        }
    }
    (is_fixture, autouse, fx_name)
}

struct FunctionBodyScanner<'a> {
    local_bindings: &'a mut FxHashMap<String, Vec<String>>,
    flags: i64,
    body_lookups: BTreeSet<String>,
}

impl<'a> Visitor<'a> for FunctionBodyScanner<'a> {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        if let ast::Stmt::Assign(a) = stmt
            && a.targets.len() == 1
            && let ast::Expr::Name(n) = &a.targets[0]
            && let ast::Expr::FString(fs) = &*a.value
            && let Some(expanded) = expand_fstring(fs, self.local_bindings)
        {
            self.local_bindings.insert(n.id.to_string(), expanded);
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(c) = expr
            && matches!(&*c.func, ast::Expr::Attribute(a) if a.attr.as_str() == "getfixturevalue")
        {
            if let Some(ast::Expr::StringLiteral(s)) = c.arguments.args.first() {
                self.body_lookups.insert(s.value.to_str().to_string());
            } else {
                self.flags |= FACT_DYNAMIC_FIXTURE;
            }
        }
        walk_expr(self, expr);
    }
}

fn inspect_function_def(
    f: &ast::StmtFunctionDef,
    cls_usefx: &BTreeSet<String>,
    collector: &mut FactsCollector,
    fn_envs: &mut FxHashMap<(u32, u32), FxHashMap<String, Vec<String>>>,
) -> i64 {
    let mut fn_marks = BTreeSet::new();
    let mut fn_usefx = BTreeSet::new();
    let (is_fixture, autouse, fx_name) = inspect_fixture_decorators(
        &f.decorator_list,
        f.name.as_str(),
        &mut fn_marks,
        &mut fn_usefx,
    );
    collector.markers.extend(fn_marks);
    let (direct_params, mut local_bindings) = extract_parametrize_map(&f.decorator_list);
    let mut body_scanner = FunctionBodyScanner {
        local_bindings: &mut local_bindings,
        flags: 0,
        body_lookups: BTreeSet::new(),
    };
    for stmt in &f.body {
        body_scanner.visit_stmt(stmt);
    }
    let flags = body_scanner.flags;
    let body_lookups = body_scanner.body_lookups;
    if !local_bindings.is_empty() {
        fn_envs.insert(
            (f.range.start().into(), f.range.end().into()),
            local_bindings,
        );
    }
    let params = param_fixtures(f, &direct_params);
    if is_fixture {
        let mut seen = FxHashSet::default();
        let mut reqs = Vec::new();
        for item in params.into_iter().chain(fn_usefx).chain(body_lookups) {
            if seen.insert(item.clone()) {
                reqs.push(item);
            }
        }
        collector.fixtures.insert(fx_name, (autouse, reqs));
    } else if f.name.starts_with("test") {
        collector.test_requests.extend(params);
        collector.test_requests.extend(fn_usefx);
        collector.test_requests.extend(cls_usefx.iter().cloned());
        collector.test_requests.extend(body_lookups);
    }
    flags
}

fn walk_definitions(
    stmts: &[ast::Stmt],
    cls_usefx: &BTreeSet<String>,
    collector: &mut FactsCollector,
    fn_envs: &mut FxHashMap<(u32, u32), FxHashMap<String, Vec<String>>>,
) -> i64 {
    let mut flags = 0;
    for stmt in stmts {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                flags |= inspect_function_def(f, cls_usefx, collector, fn_envs);
            }
            ast::Stmt::ClassDef(c) => {
                let mut c_marks = BTreeSet::new();
                let mut c_usefx = cls_usefx.clone();
                for deco in &c.decorator_list {
                    extract_mark(&deco.expression, &mut c_marks, &mut c_usefx);
                }
                for c_stmt in &c.body {
                    if let ast::Stmt::Assign(a) = c_stmt
                        && a.targets.iter().any(
                            |t| matches!(t, ast::Expr::Name(n) if n.id.as_str() == "pytestmark"),
                        )
                    {
                        extract_mark(&a.value, &mut c_marks, &mut c_usefx);
                    }
                }
                collector.markers.extend(c_marks);
                flags |= walk_definitions(&c.body, &c_usefx, collector, fn_envs);
            }
            _ => {}
        }
    }
    flags
}

struct NameCollector {
    names: FxHashSet<String>,
}

impl<'a> Visitor<'a> for NameCollector {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Name(n) = expr {
            self.names.insert(n.id.to_string());
        }
        walk_expr(self, expr);
    }
}

fn names_in_expr(expr: &ast::Expr) -> FxHashSet<String> {
    let mut c = NameCollector {
        names: FxHashSet::default(),
    };
    c.visit_expr(expr);
    c.names
}

struct AssignPairCollector {
    pairs: Vec<(String, FxHashSet<String>)>,
}

impl<'a> Visitor<'a> for AssignPairCollector {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        if let ast::Stmt::Assign(a) = stmt {
            let rhs_names = names_in_expr(&a.value);
            for target in &a.targets {
                if let ast::Expr::Name(n) = target {
                    self.pairs.push((n.id.to_string(), rhs_names.clone()));
                }
            }
        }
        walk_stmt(self, stmt);
    }
}

fn collect_tmp_names(suite: &[ast::Stmt]) -> FxHashSet<String> {
    let mut names: FxHashSet<String> = TMP_ROOTS.iter().map(|s| (*s).to_string()).collect();
    let mut collector = AssignPairCollector { pairs: Vec::new() };
    for stmt in suite {
        collector.visit_stmt(stmt);
    }
    let mut grew = true;
    while grew {
        grew = false;
        for (target, rhs) in &collector.pairs {
            if !names.contains(target) && rhs.iter().any(|r| names.contains(r)) {
                names.insert(target.clone());
                grew = true;
            }
        }
    }
    names
}

fn reads_unanchored_path(call: &ast::ExprCall, collector: &FactsCollector) -> bool {
    let cname = call_name(&call.func);
    if CWD_READS.contains(&cname.as_str()) {
        return true;
    }
    let subject = match &*call.func {
        ast::Expr::Attribute(a) if UNANCHORED_READ_ATTRS.contains(&a.attr.as_str()) => {
            Some(&*a.value)
        }
        _ if UNANCHORED_READ_FUNCTIONS.contains(&cname.as_str()) => call.arguments.args.first(),
        _ => return false,
    };
    let Some(subj) = subject else {
        return true;
    };
    if names_in_expr(subj)
        .iter()
        .any(|n| collector.tmp_names.contains(n))
    {
        return false;
    }
    resolve_anchored_path(subj, &collector.root_vars).is_none()
        && resolve_file_parents_anchor(&collector.path, subj).is_none()
}

fn resolve_dynamic_mod_targets(
    call: &ast::ExprCall,
    env: Option<&FxHashMap<String, Vec<String>>>,
) -> Option<Vec<String>> {
    let arg0 = call.arguments.args.first()?;
    match arg0 {
        ast::Expr::StringLiteral(s) => {
            let val = s.value.to_str();
            if val.starts_with('.') {
                None
            } else {
                Some(vec![val.to_string()])
            }
        }
        ast::Expr::FString(fs) => {
            let empty = FxHashMap::default();
            let expanded = expand_fstring(fs, env.unwrap_or(&empty))?;
            if expanded.iter().all(|item| !item.starts_with('.')) {
                Some(expanded)
            } else {
                None
            }
        }
        ast::Expr::Name(n) => {
            let choices = env?.get(n.id.as_str())?;
            if choices.iter().all(|item| !item.starts_with('.')) {
                Some(choices.clone())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn inspect_argv_sequence(elts: &[ast::Expr], collector: &mut FactsCollector) {
    for pair in elts.windows(2) {
        if let (ast::Expr::StringLiteral(flag), ast::Expr::StringLiteral(next)) =
            (&pair[0], &pair[1])
        {
            let flag_s = flag.value.to_str();
            let next_s = next.value.to_str();
            if flag_s == "-m" && !next_s.starts_with('-') {
                collector.dynamic_modules.insert(next_s.to_string());
            } else if flag_s == "-c" {
                collector
                    .dynamic_modules
                    .extend(parse_inline_imports(next_s));
            }
        }
    }
}

struct SafeExprWalker<'a> {
    collector: &'a mut FactsCollector,
    line_index: &'a LineIndex,
    fn_envs: &'a FxHashMap<(u32, u32), FxHashMap<String, Vec<String>>>,
    env_keys: Vec<(u32, u32)>,
    flags: i64,
}

impl<'a> SafeExprWalker<'a> {
    fn current_env(&self) -> Option<&FxHashMap<String, Vec<String>>> {
        self.env_keys.last().and_then(|k| self.fn_envs.get(k))
    }

    fn inspect_call(&mut self, call: &ast::ExprCall, whole: &ast::Expr) -> i64 {
        let cname = call_name(&call.func);
        let lineno = self.line_index.line_index(call.range().start()).get();
        if DYN_MOD_CALLS.contains(&cname.as_str()) {
            if let Some(targets) = resolve_dynamic_mod_targets(call, self.current_env()) {
                self.collector.dynamic_modules.extend(targets);
                return 0;
            }
            self.collector.unknown_sites.push((
                lineno,
                "opaque dynamic import".to_string(),
                unparse_expr(whole),
            ));
            return FACT_DYNAMIC_IMPORT;
        }
        if DYN_FILE_CALLS.contains(&cname.as_str()) {
            self.collector.unknown_sites.push((
                lineno,
                "opaque dynamic file load".to_string(),
                unparse_expr(whole),
            ));
            return FACT_DYNAMIC_IMPORT;
        }
        if let ast::Expr::Attribute(a) = &*call.func
            && !self.collector.root_vars.is_empty()
            && let Some(anchored) = resolve_anchored_path(&a.value, &self.collector.root_vars)
            && ANCHORED_READ_ATTRS.contains(&a.attr.as_str())
        {
            self.collector.anchored_resources.insert(anchored);
        }
        if reads_unanchored_path(call, self.collector) {
            FACT_UNANCHORED_READ
        } else {
            0
        }
    }
}

impl<'a> Visitor<'a> for SafeExprWalker<'a> {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    self.collector.direct_imports.insert(alias.name.to_string());
                }
            }
            ast::Stmt::ImportFrom(imp) => {
                let pairs = imp
                    .names
                    .iter()
                    .map(|alias| {
                        let orig = alias.name.to_string();
                        let bound = alias
                            .asname
                            .as_ref()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| orig.clone());
                        (orig, bound)
                    })
                    .collect();
                self.collector.from_imports.push((
                    imp.level,
                    imp.module.as_deref().unwrap_or("").to_string(),
                    pairs,
                ));
            }
            ast::Stmt::FunctionDef(f) => {
                let key = (f.range.start().into(), f.range.end().into());
                let pushed = self.fn_envs.contains_key(&key);
                if pushed {
                    self.env_keys.push(key);
                }
                walk_stmt(self, stmt);
                if pushed {
                    self.env_keys.pop();
                }
                return;
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        match expr {
            ast::Expr::Call(c) => {
                self.flags |= self.inspect_call(c, expr);
            }
            ast::Expr::List(l) => inspect_argv_sequence(&l.elts, self.collector),
            ast::Expr::Tuple(t) => inspect_argv_sequence(&t.elts, self.collector),
            _ => {}
        }
        walk_expr(self, expr);
    }
}

fn scan_raw_test_facts(
    path: &str,
    source: &str,
    pytester_native_tokens: &[String],
) -> RawFileTestFacts {
    let parsed = if source.contains('\0') {
        None
    } else {
        parse_module(source).ok()
    };
    let Some(parsed) = parsed else {
        return RawFileTestFacts {
            path: path.to_string(),
            direct_imports: Vec::new(),
            from_imports: Vec::new(),
            dynamic_modules: Vec::new(),
            anchored_resources: Vec::new(),
            fixtures: Vec::new(),
            test_requests: Vec::new(),
            markers: Vec::new(),
            plugins: Vec::new(),
            unknown_sites: vec![(1, "syntax error".to_string(), path.to_string())],
            flags: FACT_SYNTAX_ERROR,
        };
    };
    let suite = parsed.suite();
    let line_index = LineIndex::from_source_text(source);
    let mut collector = FactsCollector {
        path: path.to_string(),
        direct_imports: BTreeSet::new(),
        from_imports: Vec::new(),
        dynamic_modules: BTreeSet::new(),
        anchored_resources: BTreeSet::new(),
        fixtures: BTreeMap::new(),
        test_requests: BTreeSet::new(),
        markers: BTreeSet::new(),
        plugins: Vec::new(),
        unknown_sites: Vec::new(),
        root_vars: FxHashMap::default(),
        tmp_names: collect_tmp_names(suite),
    };
    let mut flags = if is_import_only_module(suite) {
        FACT_IMPORT_ONLY
    } else {
        0
    };
    flags |= scan_module_globals(suite, &line_index, &mut collector);
    let mut fn_envs = FxHashMap::default();
    let empty_usefx = BTreeSet::new();
    flags |= walk_definitions(suite, &empty_usefx, &mut collector, &mut fn_envs);
    let mut walker = SafeExprWalker {
        collector: &mut collector,
        line_index: &line_index,
        fn_envs: &fn_envs,
        env_keys: Vec::new(),
        flags: 0,
    };
    for stmt in suite {
        walker.visit_stmt(stmt);
    }
    flags |= walker.flags;

    let has_pytester = collector.test_requests.contains("pytester")
        || collector
            .fixtures
            .values()
            .any(|(_, reqs)| reqs.iter().any(|r| r == "pytester"));
    if has_pytester
        && pytester_native_tokens
            .iter()
            .any(|tok| source.contains(tok.as_str()))
    {
        flags |= FACT_PYTESTER_NATIVE;
    }

    let mut seen_plugins = FxHashSet::default();
    let plugins: Vec<String> = collector
        .plugins
        .into_iter()
        .filter(|p| seen_plugins.insert(p.clone()))
        .collect();

    RawFileTestFacts {
        path: path.to_string(),
        direct_imports: collector.direct_imports.into_iter().collect(),
        from_imports: collector.from_imports,
        dynamic_modules: collector.dynamic_modules.into_iter().collect(),
        anchored_resources: collector.anchored_resources.into_iter().collect(),
        fixtures: collector
            .fixtures
            .into_iter()
            .map(|(k, (auto, reqs))| (k, auto, reqs))
            .collect(),
        test_requests: collector.test_requests.into_iter().collect(),
        markers: collector.markers.into_iter().collect(),
        plugins,
        unknown_sites: collector.unknown_sites,
        flags,
    }
}

fn resolve_relative_module(file_path: &str, level: u32, mod_name: &str) -> Option<String> {
    if level == 0 {
        return (!mod_name.is_empty()).then(|| mod_name.to_string());
    }
    let mut anchor: Vec<&str> = file_path.split('/').collect();
    if !anchor.is_empty() {
        anchor.pop();
    }
    let up = (level - 1) as usize;
    if up > anchor.len() {
        return None;
    }
    let kept = &anchor[..anchor.len() - up];
    if !mod_name.is_empty() {
        if kept.is_empty() {
            Some(mod_name.to_string())
        } else {
            Some(format!("{}.{mod_name}", kept.join(".")))
        }
    } else if kept.is_empty() {
        None
    } else {
        Some(kept.join("."))
    }
}

fn resolve_test_facts(
    checkout: &TestCheckout,
    raw_by_file: &BTreeMap<String, RawFileTestFacts>,
    table: &ModuleTable,
) -> BTreeMap<String, FileTestFacts> {
    let loads_map: FxHashMap<&str, &[String]> = checkout
        .policy_loads
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let tops = &checkout.top_packages;
    let mut prelim_imports: FxHashMap<&str, BTreeSet<String>> = FxHashMap::default();
    let mut reexports_by_file: FxHashMap<&str, BTreeMap<String, String>> = FxHashMap::default();
    let mut symbol_imports: FxHashMap<&str, Vec<(String, String)>> = FxHashMap::default();

    for (rel, raw) in raw_by_file {
        let mut imps = BTreeSet::new();
        let mut reexp = BTreeMap::new();
        let mut sym_uses = Vec::new();
        for dotted in raw
            .direct_imports
            .iter()
            .chain(raw.dynamic_modules.iter())
            .chain(raw.plugins.iter())
        {
            if let Some(resolved) = table.resolve_prefix(dotted, tops) {
                imps.extend(table.module_files(&resolved, tops));
            }
        }
        for (level, mod_name, pairs) in &raw.from_imports {
            let Some(base) = resolve_relative_module(rel, *level, mod_name) else {
                continue;
            };
            let resolved_base = table.resolve_prefix(&base, tops);
            if let Some(ref rb) = resolved_base {
                imps.extend(table.module_files(rb, tops));
            }
            let src_file = resolved_base.as_deref().and_then(|rb| table.file(rb));
            for (orig_name, bound_name) in pairs {
                if orig_name == "*" {
                    continue;
                }
                let candidate = format!("{base}.{orig_name}");
                if table.kind(&candidate).is_some() {
                    imps.extend(table.module_files(&candidate, tops));
                } else if let Some(sf) = src_file {
                    reexp.insert(bound_name.clone(), format!("{sf}:{orig_name}"));
                    sym_uses.push((sf.to_string(), orig_name.clone()));
                }
            }
        }
        if let Some(load_dirs) = loads_map.get(rel.as_str()) {
            for load_dir in *load_dirs {
                let prefix = format!("{load_dir}/");
                for py_file in &checkout.python_files {
                    if py_file == load_dir || py_file.starts_with(&prefix) {
                        imps.insert(py_file.clone());
                    }
                }
            }
        }
        prelim_imports.insert(rel.as_str(), imps);
        reexports_by_file.insert(rel.as_str(), reexp);
        symbol_imports.insert(rel.as_str(), sym_uses);
    }

    let trace_reexport = |src_file: &str, sym_name: &str| -> Option<String> {
        let mut seen = FxHashSet::default();
        let mut curr_file = src_file.to_string();
        let mut curr_sym = sym_name.to_string();
        while seen.insert((curr_file.clone(), curr_sym.clone())) {
            let Some(target) = reexports_by_file
                .get(curr_file.as_str())
                .and_then(|m| m.get(&curr_sym))
            else {
                return Some(curr_file);
            };
            let (next_f, next_s) = target.split_once(':')?;
            curr_file = next_f.to_string();
            curr_sym = next_s.to_string();
        }
        None
    };

    let mut out = BTreeMap::new();
    for (rel, raw) in raw_by_file {
        let mut imps = prelim_imports[rel.as_str()].clone();
        for (src_file, sym_name) in &symbol_imports[rel.as_str()] {
            if let Some(origin) = trace_reexport(src_file, sym_name) {
                imps.insert(origin);
            }
        }
        let mut flags = raw.flags;
        let parts: Vec<&str> = rel.split('/').collect();
        let in_tests = parts.len() > 1 && parts[..parts.len() - 1].contains(&"tests");
        let unknowns = if loads_map.contains_key(rel.as_str())
            || (checkout.policy_external.contains(rel) && !in_tests)
        {
            flags &= !FACT_DYNAMIC_IMPORT;
            Vec::new()
        } else {
            raw.unknown_sites.clone()
        };
        out.insert(
            rel.clone(),
            FileTestFacts {
                imports: imps.into_iter().collect(),
                resources: raw.anchored_resources.clone(),
                reexports: reexports_by_file[rel.as_str()]
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                fixtures: raw.fixtures.clone(),
                test_requests: raw.test_requests.clone(),
                markers: raw.markers.clone(),
                plugins: raw.plugins.clone(),
                unknown_sites: unknowns,
                flags,
            },
        );
    }
    out
}

// ---------------------------------------------------------------------------
// Checkout discovery (parity with meizel/test_graph/checkout_plan.py)
// ---------------------------------------------------------------------------

fn is_test_config_file(rel: &str) -> bool {
    CONFIG_EXACT.contains(&rel)
        || rel.ends_with("/meizel.toml")
        || rel.ends_with("/path_scopes.toml")
}

fn is_test_basename(name: &str) -> bool {
    name != "conftest.py" && (name.starts_with("test_") || name.ends_with("_test.py"))
}

fn discover_top_packages(
    python_files: &[String],
    manifests: &BTreeMap<String, String>,
) -> Result<BTreeSet<String>, String> {
    if let Some(root_manifest) = manifests.get("meizel.toml")
        && root_manifest.contains("[roles]")
    {
        let doc: toml::Value = toml::from_str(root_manifest)
            .map_err(|e| format!("meizel.toml: cannot read the roles: {e}"))?;
        let Some(tbl) = doc.get("roles") else {
            return Err("meizel.toml: has no [roles] table".to_string());
        };
        let (found, problems) = check_roles_table(tbl);
        if !problems.is_empty() {
            let joined = problems
                .iter()
                .map(|(_, msg)| msg.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(format!("meizel.toml: invalid [roles]: {joined}"));
        }
        let mut tops: BTreeSet<String> = select_packages(&found, CODE_ROLE_NAMES)
            .into_iter()
            .collect();
        tops.insert("tests".to_string());
        return Ok(tops);
    }
    let mut tops: BTreeSet<String> = python_files
        .iter()
        .filter(|rel| rel.contains('/'))
        .map(|rel| first_segment(rel).to_string())
        .collect();
    tops.insert("tests".to_string());
    Ok(tops)
}

fn pytest_test_hosts(pyproject_text: &str) -> Result<Vec<String>, String> {
    let doc: toml::Value = toml::from_str(pyproject_text).map_err(|e| e.to_string())?;
    let ini_options = doc
        .get("tool")
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("pytest"))
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("ini_options"))
        .and_then(toml::Value::as_table)
        .ok_or_else(|| {
            "pyproject.toml must configure tool.pytest.ini_options.testpaths".to_string()
        })?;
    let paths = ini_options
        .get("testpaths")
        .and_then(toml::Value::as_array)
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| {
            "pytest testpaths must be a nonempty list of directory patterns".to_string()
        })?;
    let mut hosts = Vec::new();
    for item in paths {
        let pattern = item
            .as_str()
            .ok_or_else(|| "pytest testpaths entries must be strings".to_string())?;
        let host = if pattern == "tests" {
            "tests"
        } else {
            let Some((h, tail)) = pattern.split_once('/') else {
                return Err(format!("unsupported pytest testpaths pattern: {pattern:?}"));
            };
            if tail != "**/tests"
                || matches!(h, "" | "." | ".." | "tests")
                || h.chars().any(|c| matches!(c, '*' | '?' | '[' | ']' | '\\'))
            {
                return Err(format!("unsupported pytest testpaths pattern: {pattern:?}"));
            }
            h
        };
        if hosts.iter().any(|existing: &String| existing == host) {
            return Err(format!("duplicate pytest test host: {host:?}"));
        }
        hosts.push(host.to_string());
    }
    Ok(hosts)
}

fn parse_pytest_ini_patterns(ini_text: &str) -> Option<Vec<String>> {
    let mut in_pytest = false;
    let mut raw_val: Option<String> = None;
    let mut reading_testpaths = false;
    for line in ini_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[')
            && let Some(sec) = rest.strip_suffix(']')
        {
            in_pytest = sec.trim() == "pytest";
            reading_testpaths = false;
            continue;
        }
        if !in_pytest {
            continue;
        }
        if line.starts_with([' ', '\t']) && reading_testpaths {
            if let Some(ref mut v) = raw_val {
                v.push(' ');
                v.push_str(trimmed);
            }
            continue;
        }
        reading_testpaths = false;
        let sep = line.find(['=', ':']);
        if let Some(idx) = sep {
            let key = line[..idx].trim().to_ascii_lowercase();
            if key == "testpaths" {
                raw_val = Some(line[idx + 1..].trim().to_string());
                reading_testpaths = true;
            }
        }
    }
    let raw = raw_val?;
    let entries: Vec<String> = raw
        .split_whitespace()
        .map(|tok| tok.trim_matches('/').to_string())
        .filter(|tok| !tok.is_empty())
        .collect();
    (!entries.is_empty()).then_some(entries)
}

fn matches_ini_pattern(rel: &str, pattern: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    if pattern == "tests" {
        return parts.first() == Some(&"tests");
    }
    if let Some(prefix) = pattern.strip_suffix("/**/tests") {
        let slash_prefix = format!("{prefix}/");
        return (rel.starts_with(&slash_prefix) || parts.first() == Some(&prefix))
            && parts.len() > 1
            && parts[..parts.len() - 1].contains(&"tests");
    }
    rel == pattern || rel.starts_with(&format!("{pattern}/"))
}

fn discover_collectable(
    python_files: &[String],
    config_texts: &BTreeMap<String, String>,
    excluded: &[String],
) -> Result<BTreeSet<String>, String> {
    let candidates: Vec<&String> = python_files
        .iter()
        .filter(|rel| !starts_with_any(rel, excluded) && is_test_basename(rpartition_slash(rel).1))
        .collect();
    if let Some(pyproject) = config_texts.get("pyproject.toml")
        && pyproject.contains("[tool.pytest.ini_options]")
        && pyproject.contains("testpaths")
    {
        let hosts: FxHashSet<String> = pytest_test_hosts(pyproject)?.into_iter().collect();
        return Ok(candidates
            .into_iter()
            .filter(|rel| {
                let parts: Vec<&str> = rel.split('/').collect();
                hosts.contains(parts[0])
                    && parts.len() > 1
                    && parts[..parts.len() - 1].contains(&"tests")
            })
            .cloned()
            .collect());
    }
    if let Some(ini_text) = config_texts.get("pytest.ini") {
        let Some(patterns) = parse_pytest_ini_patterns(ini_text) else {
            return Ok(candidates.into_iter().cloned().collect());
        };
        return Ok(candidates
            .into_iter()
            .filter(|rel| patterns.iter().any(|pat| matches_ini_pattern(rel, pat)))
            .cloned()
            .collect());
    }
    Ok(candidates
        .into_iter()
        .filter(|rel| {
            let parts: Vec<&str> = rel.split('/').collect();
            parts.len() > 1 && parts[..parts.len() - 1].contains(&"tests")
        })
        .cloned()
        .collect())
}

fn tests_directories(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path.split('/').collect();
    parts[..parts.len().saturating_sub(1)]
        .iter()
        .enumerate()
        .filter(|(_, p)| **p == "tests")
        .map(|(idx, _)| parts[..=idx].join("/"))
        .collect()
}

fn parse_path_scopes(
    config_texts: &BTreeMap<String, String>,
) -> Result<Vec<(String, String, Vec<String>)>, String> {
    let mut found = Vec::new();
    for (rel_path, text) in config_texts {
        if rel_path != "path_scopes.toml" && !rel_path.ends_with("/path_scopes.toml") {
            continue;
        }
        let directory = rpartition_slash(rel_path).0;
        let doc: toml::Value = toml::from_str(text).map_err(|e| e.to_string())?;
        let tbl = doc
            .as_table()
            .ok_or_else(|| format!("{rel_path}: must be a TOML table"))?;
        for (mod_name, raw_val) in tbl {
            let arr = raw_val
                .as_array()
                .filter(|a| a.iter().all(toml::Value::is_str))
                .ok_or_else(|| format!("{rel_path}: {mod_name} must be a list of path strings"))?;
            let scopes = arr
                .iter()
                .map(|v| {
                    let name = v.as_str().unwrap_or("");
                    if name == "." {
                        directory.to_string()
                    } else if directory.is_empty() {
                        name.to_string()
                    } else {
                        format!("{directory}/{name}")
                    }
                })
                .collect();
            found.push((rel_path.clone(), mod_name.clone(), scopes));
        }
    }
    Ok(found)
}

fn merge_doc_allowances(
    doc: &toml::Value,
    prefix: &str,
    loads: &mut BTreeMap<String, BTreeSet<String>>,
    external: &mut BTreeSet<String>,
) {
    if let Some(doc_loads) = doc.get("loads").and_then(toml::Value::as_table) {
        for (key, targets) in doc_loads {
            if let Some(arr) = targets.as_array()
                && arr.iter().all(toml::Value::is_str)
            {
                let full_key = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}/{key}")
                };
                let entry = loads.entry(full_key).or_default();
                for t in arr {
                    if let Some(s) = t.as_str() {
                        entry.insert(s.to_string());
                    }
                }
            }
        }
    }
    if let Some(doc_ext) = doc.get("external").and_then(toml::Value::as_table) {
        for (key, reason) in doc_ext {
            if reason.is_str() {
                let full_key = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}/{key}")
                };
                external.insert(full_key);
            }
        }
    }
}

type LoadsAndExternal = (Vec<(String, Vec<String>)>, BTreeSet<String>);

fn parse_loads_and_external(
    config_texts: &BTreeMap<String, String>,
    manifests: &BTreeMap<String, String>,
) -> Result<LoadsAndExternal, String> {
    let mut loads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut external = BTreeSet::new();
    if let Some(policy_text) = config_texts.get(POLICY_FILE)
        && !policy_text.is_empty()
    {
        let doc: toml::Value = toml::from_str(policy_text).map_err(|e| e.to_string())?;
        merge_doc_allowances(&doc, "", &mut loads, &mut external);
    }
    for (m_path, m_text) in manifests {
        let directory = rpartition_slash(m_path).0;
        let Ok(doc) = toml::from_str::<toml::Value>(m_text) else {
            continue;
        };
        merge_doc_allowances(&doc, directory, &mut loads, &mut external);
    }
    let sorted_loads = loads
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    Ok((sorted_loads, external))
}

fn discover_global_files(
    raw_by_file: &BTreeMap<String, RawFileTestFacts>,
    table: &ModuleTable,
    top_packages: &BTreeSet<String>,
) -> BTreeSet<String> {
    if !raw_by_file.contains_key("conftest.py") {
        return BTreeSet::new();
    }
    let mut global_set = BTreeSet::new();
    global_set.insert("conftest.py".to_string());
    let mut queue = VecDeque::new();
    queue.push_back("conftest.py".to_string());
    while let Some(curr) = queue.pop_front() {
        let Some(raw) = raw_by_file.get(&curr) else {
            continue;
        };
        let mut candidates: Vec<String> = raw.plugins.clone();
        for direct in &raw.direct_imports {
            if direct.split('.').next() == Some("tests") {
                candidates.push(direct.clone());
            }
        }
        for (level, mod_name, pairs) in &raw.from_imports {
            if *level == 0 && mod_name.split('.').next() == Some("tests") {
                candidates.push(mod_name.clone());
                for (orig, _) in pairs {
                    if orig != "*" {
                        candidates.push(format!("{mod_name}.{orig}"));
                    }
                }
            }
        }
        for dotted in candidates {
            let Some(resolved) = table.resolve_prefix(&dotted, top_packages) else {
                continue;
            };
            for mfile in table.module_files(&resolved, top_packages) {
                if global_set.insert(mfile.clone()) {
                    queue.push_back(mfile);
                }
            }
        }
    }
    global_set
}

fn discover_native_spawners(
    config_texts: &BTreeMap<String, String>,
    raw_by_file: &BTreeMap<String, RawFileTestFacts>,
) -> Result<BTreeSet<String>, String> {
    let Some(policy_text) = config_texts.get(POLICY_FILE) else {
        return Ok(BTreeSet::new());
    };
    if policy_text.is_empty() {
        return Ok(BTreeSet::new());
    }
    let doc: toml::Value = toml::from_str(policy_text).map_err(|e| e.to_string())?;
    let Some(single_owner) = doc.get("single-owner").and_then(toml::Value::as_table) else {
        return Ok(BTreeSet::new());
    };
    let mut spawners = BTreeSet::new();
    for section in single_owner.values() {
        let Some(sec_tbl) = section.as_table() else {
            continue;
        };
        for rel_path in sec_tbl.keys() {
            if let Some(raw) = raw_by_file.get(rel_path)
                && (raw.direct_imports.iter().any(|d| d == "subprocess")
                    || raw
                        .from_imports
                        .iter()
                        .any(|(_, m, _)| m.starts_with("subprocess")))
            {
                spawners.insert(rel_path.clone());
            }
        }
    }
    Ok(spawners)
}

fn resolve_test_checkout(
    all_files: Vec<String>,
    config_texts: &BTreeMap<String, String>,
    raw_by_file: &BTreeMap<String, RawFileTestFacts>,
) -> Result<(TestCheckout, BTreeMap<String, FileTestFacts>), String> {
    let all_set: BTreeSet<String> = all_files.into_iter().collect();
    let graph =
        TestGraphPolicy::from_policy_text(config_texts.get(POLICY_FILE).map(String::as_str));
    let python_files: Vec<String> = all_set
        .iter()
        .filter(|p| p.ends_with(".py"))
        .cloned()
        .collect();
    let manifests: BTreeMap<String, String> = config_texts
        .iter()
        .filter(|(k, _)| k.as_str() == "meizel.toml" || k.ends_with("/meizel.toml"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let top_packages = discover_top_packages(&python_files, &manifests)?;
    let collectable = discover_collectable(&python_files, config_texts, &graph.excluded_prefixes)?;
    let test_dirs: BTreeSet<String> = collectable
        .iter()
        .flat_map(|p| tests_directories(p))
        .collect();
    let conftests: BTreeSet<String> = python_files
        .iter()
        .filter(|p| p.as_str() == "conftest.py" || p.ends_with("/conftest.py"))
        .cloned()
        .collect();
    let table = ModuleTable::build(&python_files, &top_packages);
    let global_files = discover_global_files(raw_by_file, &table, &top_packages);
    let path_scopes = parse_path_scopes(config_texts)?;
    let (policy_loads, policy_external) = parse_loads_and_external(config_texts, &manifests)?;
    let native_spawners = discover_native_spawners(config_texts, raw_by_file)?;
    let checkout = TestCheckout {
        python_files,
        all_files: std::sync::Arc::new(all_set),
        top_packages,
        test_dirs,
        collectable,
        conftests,
        global_files,
        path_scopes,
        policy_loads,
        policy_external,
        native_spawners,
        graph,
    };
    let facts = resolve_test_facts(&checkout, raw_by_file, &table);
    Ok((checkout, facts))
}

fn load_test_graph_state(
    universe: &Universe,
    scanner_digest: &str,
    precomputed_digests: Option<BTreeMap<String, String>>,
    use_cache: bool,
) -> Result<TestGraphState, String> {
    if universe.git_common_dir().is_none() {
        let all_files = walk_non_git_files(&universe.root);
        let mut configs = BTreeMap::new();
        for rel in &all_files {
            if is_test_config_file(rel) {
                configs.insert(rel.clone(), read_text_at(&universe.root, rel)?);
            }
        }
        let graph = TestGraphPolicy::from_policy_text(configs.get(POLICY_FILE).map(String::as_str));
        let py_files: Vec<&String> = all_files
            .iter()
            .filter(|r| r.ends_with(".py") && !starts_with_any(r, &graph.excluded_prefixes))
            .collect();
        let scanned: Result<Vec<(String, RawFileTestFacts)>, String> = py_files
            .par_iter()
            .map(|rel| {
                let src = read_text_at(&universe.root, rel)?;
                Ok((
                    (*rel).clone(),
                    scan_raw_test_facts(rel, &src, &graph.pytester_native_tokens),
                ))
            })
            .collect();
        let raw_map: BTreeMap<String, RawFileTestFacts> = scanned?.into_iter().collect();
        let (checkout, facts) = resolve_test_checkout(all_files, &configs, &raw_map)?;
        return Ok(TestGraphState {
            checkout,
            facts,
            digests: BTreeMap::new(),
        });
    }

    let digests = precomputed_digests.unwrap_or_else(|| git_test_digests(universe));
    let all_files: Vec<String> = digests.keys().cloned().collect();
    let mut configs = BTreeMap::new();
    for rel in &all_files {
        if is_test_config_file(rel) {
            configs.insert(rel.clone(), read_text_at(&universe.root, rel)?);
        }
    }
    let graph = TestGraphPolicy::from_policy_text(configs.get(POLICY_FILE).map(String::as_str));
    let py_files: Vec<&String> = all_files
        .iter()
        .filter(|r| r.ends_with(".py") && !starts_with_any(r, &graph.excluded_prefixes))
        .collect();
    let keys: Vec<(String, String)> = py_files
        .iter()
        .map(|rel| {
            let ckey = format!("pytest-facts:v1:{scanner_digest}:{rel}:{}", digests[*rel]);
            ((*rel).clone(), ckey)
        })
        .collect();
    let key_names: Vec<String> = keys.iter().map(|(_, ck)| ck.clone()).collect();
    let cached = if use_cache {
        cache_get_many(universe, &key_names)
    } else {
        BTreeMap::new()
    };

    let mut raw_map = BTreeMap::new();
    let mut misses: Vec<(String, String)> = Vec::new();
    for (rel, ckey) in keys {
        if let Some(hit) = cached.get(&ckey)
            && let Some(decoded) = decode_raw_facts(hit)
        {
            raw_map.insert(rel, decoded);
        } else {
            misses.push((rel, ckey));
        }
    }
    if !misses.is_empty() {
        let scanned: Result<Vec<(String, String, RawFileTestFacts, String)>, String> = misses
            .par_iter()
            .map(|(rel, ckey)| {
                let src = read_text_at(&universe.root, rel)?;
                let facts = scan_raw_test_facts(rel, &src, &graph.pytester_native_tokens);
                let encoded = encode_raw_facts(&facts);
                Ok((rel.clone(), ckey.clone(), facts, encoded))
            })
            .collect();
        let mut updates = BTreeMap::new();
        for (rel, ckey, facts, encoded) in scanned? {
            raw_map.insert(rel, facts);
            updates.insert(ckey, encoded);
        }
        cache_put_many(universe, &updates);
    }

    let (checkout, facts) = resolve_test_checkout(all_files, &configs, &raw_map)?;
    Ok(TestGraphState {
        checkout,
        facts,
        digests,
    })
}

// ---------------------------------------------------------------------------
// Lane derivation (parity with meizel/test_graph/lanes.py)
// ---------------------------------------------------------------------------

fn ancestor_conftests(test_path: &str, conftests: &BTreeSet<String>) -> Vec<String> {
    let mut found = Vec::new();
    let mut directory = rpartition_slash(test_path).0;
    loop {
        let candidate = if directory.is_empty() {
            "conftest.py".to_string()
        } else {
            format!("{directory}/conftest.py")
        };
        if conftests.contains(&candidate) {
            found.push(candidate);
        }
        if directory.is_empty() {
            break;
        }
        directory = rpartition_slash(directory).0;
    }
    found
}

fn plugin_closure(
    holder: &str,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
    table: &ModuleTable,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = FxHashSet::default();
    let mut queue = VecDeque::new();
    if let Some(f) = facts_by_file.get(holder) {
        for p in &f.plugins {
            queue.push_back(p.as_str());
        }
    }
    while let Some(dotted) = queue.pop_front() {
        if let Some(mod_file) = table.file(dotted)
            && seen.insert(mod_file.to_string())
        {
            found.push(mod_file.to_string());
            if let Some(sub) = facts_by_file.get(mod_file) {
                for p in &sub.plugins {
                    queue.push_back(p.as_str());
                }
            }
        }
    }
    found
}

type FixtureDef = (String, bool, Vec<String>);

fn build_holder_fixtures(
    facts_by_file: &BTreeMap<String, FileTestFacts>,
) -> FxHashMap<String, FxHashMap<String, FixtureDef>> {
    let mut direct_fx: FxHashMap<&str, FxHashMap<&str, (bool, &[String])>> = FxHashMap::default();
    let mut reexp_map: FxHashMap<&str, FxHashMap<&str, &str>> = FxHashMap::default();
    for (rel, f) in facts_by_file {
        let mut df = FxHashMap::default();
        for (name, auto, reqs) in &f.fixtures {
            df.insert(name.as_str(), (*auto, reqs.as_slice()));
        }
        direct_fx.insert(rel.as_str(), df);
        let mut rm = FxHashMap::default();
        for (k, v) in &f.reexports {
            rm.insert(k.as_str(), v.as_str());
        }
        reexp_map.insert(rel.as_str(), rm);
    }

    let resolve_one = |holder: &str, fx_name: &str| -> Option<FixtureDef> {
        let mut seen = FxHashSet::default();
        let mut curr_h = holder;
        let mut curr_fx = fx_name;
        while seen.insert((curr_h, curr_fx)) {
            if let Some(&(auto, reqs)) = direct_fx.get(curr_h).and_then(|m| m.get(curr_fx)) {
                return Some((curr_h.to_string(), auto, reqs.to_vec()));
            }
            let target = reexp_map.get(curr_h).and_then(|m| m.get(curr_fx))?;
            let (nh, nfx) = target.split_once(':')?;
            curr_h = nh;
            curr_fx = nfx;
        }
        None
    };

    let mut out = FxHashMap::default();
    for rel in facts_by_file.keys() {
        let mut entries: FxHashMap<String, FixtureDef> = FxHashMap::default();
        if let Some(df) = direct_fx.get(rel.as_str()) {
            for (&name, &(auto, reqs)) in df {
                entries.insert(name.to_string(), (rel.clone(), auto, reqs.to_vec()));
            }
        }
        if let Some(rm) = reexp_map.get(rel.as_str()) {
            for &local_name in rm.keys() {
                if !entries.contains_key(local_name)
                    && let Some(resolved) = resolve_one(rel, local_name)
                {
                    entries.insert(local_name.to_string(), resolved);
                }
            }
        }
        out.insert(rel.clone(), entries);
    }
    out
}

fn path_scope_holders_by_test(
    checkout: &TestCheckout,
    table: &ModuleTable,
) -> FxHashMap<String, Vec<String>> {
    let mut by_test: FxHashMap<String, Vec<String>> = checkout
        .collectable
        .iter()
        .map(|t| (t.clone(), Vec::new()))
        .collect();
    for (_, dotted_mod, scopes) in &checkout.path_scopes {
        let Some(mod_file) = table.file(dotted_mod) else {
            continue;
        };
        for scope in scopes {
            let prefix = format!("{scope}/");
            for test in &checkout.collectable {
                if (test == scope || test.starts_with(&prefix))
                    && let Some(list) = by_test.get_mut(test)
                    && !list.iter().any(|x| x == mod_file)
                {
                    list.push(mod_file.to_string());
                }
            }
        }
    }
    by_test
}

fn derive_test_lanes(
    checkout: &TestCheckout,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
) -> TestLanes {
    let table = ModuleTable::build(&checkout.python_files, &checkout.top_packages);
    let holder_fixtures = build_holder_fixtures(facts_by_file);
    let ps_by_test = path_scope_holders_by_test(checkout, &table);

    let mut static_tests = BTreeSet::new();
    let mut native_tests = BTreeSet::new();
    let mut reasons = Vec::new();
    for test_path in &checkout.collectable {
        let ps_holders = ps_by_test.get(test_path).map(Vec::as_slice).unwrap_or(&[]);
        match classify_one_test(
            test_path,
            checkout,
            facts_by_file,
            &table,
            &holder_fixtures,
            ps_holders,
        ) {
            None => {
                static_tests.insert(test_path.clone());
            }
            Some(reason) => {
                native_tests.insert(test_path.clone());
                reasons.push((test_path.clone(), reason));
            }
        }
    }
    TestLanes {
        static_tests,
        native_tests,
        reasons,
    }
}

fn classify_one_test(
    test_path: &str,
    checkout: &TestCheckout,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
    table: &ModuleTable,
    holder_fixtures: &FxHashMap<String, FxHashMap<String, FixtureDef>>,
    ps_holders: &[String],
) -> Option<String> {
    let t_facts = facts_by_file.get(test_path)?;
    if (t_facts.flags & FACT_SYNTAX_ERROR) != 0 {
        return Some("syntax_error".to_string());
    }
    let first_native_mark = t_facts
        .markers
        .iter()
        .find(|m| checkout.graph.native_markers.contains(*m));
    if let Some(mark) = first_native_mark {
        return Some(format!("marker:{mark}"));
    }
    if (t_facts.flags & FACT_DYNAMIC_FIXTURE) != 0 {
        return Some("dynamic_fixture".to_string());
    }

    let anc_conftests = ancestor_conftests(test_path, &checkout.conftests);
    let mut holders = vec![test_path.to_string()];
    holders.extend(plugin_closure(test_path, facts_by_file, table));
    for holder in ps_holders.iter().chain(anc_conftests.iter()) {
        if !holders.contains(holder) {
            holders.push(holder.clone());
        }
        for plugin_file in plugin_closure(holder, facts_by_file, table) {
            if !holders.contains(&plugin_file) {
                holders.push(plugin_file);
            }
        }
    }

    let mut visible_fx: FxHashMap<&str, &FixtureDef> = FxHashMap::default();
    let mut autouse_names: BTreeSet<String> = BTreeSet::new();
    for holder in &holders {
        if let Some(entries) = holder_fixtures.get(holder) {
            for (name, entry) in entries {
                visible_fx.entry(name.as_str()).or_insert(entry);
                if entry.1 {
                    autouse_names.insert(name.clone());
                }
            }
        }
    }

    let mut initial_reqs: BTreeSet<String> = t_facts.test_requests.iter().cloned().collect();
    initial_reqs.extend(autouse_names);
    let mut req_queue: VecDeque<String> = initial_reqs.into_iter().collect();
    let mut seen_fx = FxHashSet::default();
    let mut active_fx_files = BTreeSet::new();
    while let Some(fx) = req_queue.pop_front() {
        if !seen_fx.insert(fx.clone()) {
            continue;
        }
        if checkout.graph.native_fixtures.contains(&fx) {
            return Some(format!("fixture:{fx}"));
        }
        if fx == "pytester" && (t_facts.flags & FACT_PYTESTER_NATIVE) != 0 {
            return Some("fixture:pytester".to_string());
        }
        let Some(&(def_file, _, sub_reqs)) = visible_fx.get(fx.as_str()) else {
            continue;
        };
        if !checkout.global_files.contains(def_file) {
            if let Some(def_facts) = facts_by_file.get(def_file)
                && (def_facts.flags & FACT_DYNAMIC_FIXTURE) != 0
            {
                return Some(format!("dynamic_fixture:{def_file}"));
            }
            active_fx_files.insert(def_file.clone());
        }
        for sub in sub_reqs {
            req_queue.push_back(sub.clone());
        }
    }

    let mut seed_files = BTreeSet::new();
    seed_files.insert(test_path.to_string());
    let roots = std::iter::once(test_path)
        .chain(
            anc_conftests
                .iter()
                .map(String::as_str)
                .filter(|cf| *cf != "conftest.py"),
        )
        .chain(ps_holders.iter().map(String::as_str))
        .chain(active_fx_files.iter().map(String::as_str));
    for root_file in roots {
        seed_files.insert(root_file.to_string());
        let dotted = root_file
            .strip_suffix(".py")
            .unwrap_or(root_file)
            .replace('/', ".");
        seed_files.extend(table.module_files(&dotted, &checkout.top_packages));
    }

    let mut mod_queue: VecDeque<String> = seed_files
        .into_iter()
        .filter(|s| !checkout.global_files.contains(s))
        .collect();
    let mut visited = FxHashSet::default();
    while let Some(mod_path) = mod_queue.pop_front() {
        if !visited.insert(mod_path.clone()) {
            continue;
        }
        if checkout.graph.native_modules.contains(&mod_path)
            || checkout.native_spawners.contains(&mod_path)
        {
            return Some(format!("native_module:{mod_path}"));
        }
        let Some(m_facts) = facts_by_file.get(&mod_path) else {
            return Some(format!("syntax_error:{mod_path}"));
        };
        if (m_facts.flags & FACT_SYNTAX_ERROR) != 0 {
            return Some(format!("syntax_error:{mod_path}"));
        }
        if (m_facts.flags & FACT_DYNAMIC_IMPORT) != 0 {
            return Some(format!("dynamic_import:{mod_path}"));
        }
        if (m_facts.flags & FACT_IMPORT_ONLY) != 0 && !mod_path.ends_with("/__init__.py") {
            continue;
        }
        for nxt in &m_facts.imports {
            if !visited.contains(nxt) && !checkout.global_files.contains(nxt) {
                mod_queue.push_back(nxt.clone());
            }
        }
    }
    None
}

fn load_lanes(
    universe: &Universe,
    scanner_digest: &str,
    use_cache: bool,
) -> Result<TestLanes, String> {
    if universe.git_common_dir().is_none() {
        let state = load_test_graph_state(universe, scanner_digest, None, false)?;
        return Ok(derive_test_lanes(&state.checkout, &state.facts));
    }
    let digests = git_test_digests(universe);
    load_lanes_with_digests(universe, scanner_digest, &digests, use_cache)
}

fn load_lanes_with_digests(
    universe: &Universe,
    scanner_digest: &str,
    digests: &BTreeMap<String, String>,
    use_cache: bool,
) -> Result<TestLanes, String> {
    let lanes_key = format!(
        "pytest-lanes:v1:{}",
        hash_test_tree(scanner_digest, digests)
    );
    if use_cache
        && let Some(hit) =
            cache_get_many(universe, std::slice::from_ref(&lanes_key)).get(&lanes_key)
        && let Some(decoded) = TestLanes::decode(hit)
    {
        return Ok(decoded);
    }
    let state = load_test_graph_state(universe, scanner_digest, Some(digests.clone()), use_cache)?;
    let lanes = derive_test_lanes(&state.checkout, &state.facts);
    if use_cache {
        let mut updates = BTreeMap::new();
        updates.insert(lanes_key, lanes.encode());
        cache_put_many(universe, &updates);
    }
    Ok(lanes)
}

fn load_lanes_with_state(
    universe: &Universe,
    scanner_digest: &str,
    state: &TestGraphState,
    use_cache: bool,
) -> Result<TestLanes, String> {
    if universe.git_common_dir().is_none() {
        return Ok(derive_test_lanes(&state.checkout, &state.facts));
    }
    let lanes_key = format!(
        "pytest-lanes:v1:{}",
        hash_test_tree(scanner_digest, &state.digests)
    );
    if use_cache
        && let Some(hit) =
            cache_get_many(universe, std::slice::from_ref(&lanes_key)).get(&lanes_key)
        && let Some(decoded) = TestLanes::decode(hit)
    {
        return Ok(decoded);
    }
    let lanes = derive_test_lanes(&state.checkout, &state.facts);
    if use_cache {
        let mut updates = BTreeMap::new();
        updates.insert(lanes_key, lanes.encode());
        cache_put_many(universe, &updates);
    }
    Ok(lanes)
}

// ---------------------------------------------------------------------------
// Impact selection & input closures (parity with impact.py & closure.py)
// ---------------------------------------------------------------------------

fn propagate_test_consumers(
    edges: &BTreeMap<String, BTreeSet<String>>,
    tests: &BTreeSet<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    let ordered: Vec<String> = tests.iter().cloned().collect();
    let words = ordered.len().div_ceil(64);
    let mut reached: FxHashMap<String, Vec<u64>> = FxHashMap::default();
    let mut pending = VecDeque::new();
    let mut queued = FxHashSet::default();
    for (offset, test) in ordered.iter().enumerate() {
        let mut bits = vec![0u64; words];
        bits[offset / 64] |= 1u64 << (offset % 64);
        reached.insert(test.clone(), bits);
        pending.push_back(test.clone());
        queued.insert(test.clone());
    }
    while let Some(source) = pending.pop_front() {
        queued.remove(&source);
        let Some(src_bits) = reached.get(&source).cloned() else {
            continue;
        };
        let Some(deps) = edges.get(&source) else {
            continue;
        };
        for dep in deps {
            let entry = reached
                .entry(dep.clone())
                .or_insert_with(|| vec![0u64; words]);
            let mut changed = false;
            for (dst_w, &src_w) in entry.iter_mut().zip(src_bits.iter()) {
                let before = *dst_w;
                let after = before | src_w;
                if before != after {
                    *dst_w = after;
                    changed = true;
                }
            }
            if changed && queued.insert(dep.clone()) {
                pending.push_back(dep.clone());
            }
        }
    }
    let mut reverse = BTreeMap::new();
    for (dep_path, bits) in reached {
        let mut names = BTreeSet::new();
        for (wi, mut word) in bits.into_iter().enumerate() {
            while word != 0 {
                let tz = word.trailing_zeros() as usize;
                names.insert(ordered[wi * 64 + tz].clone());
                word &= word - 1;
            }
        }
        reverse.insert(dep_path, names);
    }
    reverse
}

type FixtureEdges = (BTreeMap<String, BTreeSet<String>>, Vec<(String, String)>);

fn fixture_dependency_edges(checkout: &TestCheckout, table: &ModuleTable) -> FixtureEdges {
    let tops = &checkout.top_packages;
    let mut edges: BTreeMap<String, BTreeSet<String>> = checkout
        .collectable
        .iter()
        .map(|t| (t.clone(), BTreeSet::new()))
        .collect();
    let mut missing = Vec::new();
    for test in &checkout.collectable {
        let dotted = test.strip_suffix(".py").unwrap_or(test).replace('/', ".");
        let entry = edges.entry(test.clone()).or_default();
        entry.extend(table.module_files(&dotted, tops));
        let mut directory = rpartition_slash(test).0;
        while !directory.is_empty() {
            let conftest = format!("{directory}/conftest.py");
            if checkout.conftests.contains(&conftest) {
                entry.insert(conftest);
            }
            directory = rpartition_slash(directory).0;
        }
    }
    for (source_toml, dotted_mod, scopes) in &checkout.path_scopes {
        let mut files: BTreeSet<String> =
            table.module_files(dotted_mod, tops).into_iter().collect();
        files.insert(source_toml.clone());
        let first = dotted_mod.split('.').next().unwrap_or(dotted_mod);
        if tops.contains(first) && table.kind(dotted_mod).is_none() {
            missing.push((source_toml.clone(), dotted_mod.clone()));
        }
        for scope in scopes {
            let prefix = format!("{scope}/");
            for test in &checkout.collectable {
                if test == scope || test.starts_with(&prefix) {
                    edges
                        .entry(test.clone())
                        .or_default()
                        .extend(files.iter().cloned());
                }
            }
        }
    }
    (edges, missing)
}

fn tree_scan_pins(
    collectable: &BTreeSet<String>,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
    pins: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for path in collectable {
        let base = rpartition_slash(path).1;
        let is_lint = base.starts_with("test_lint_") && base.ends_with(".py");
        let is_registry = facts_by_file
            .get(path)
            .is_some_and(|f| f.markers.iter().any(|m| m == "registry"));
        if is_lint || is_registry || pins.contains(path) {
            out.insert(path.clone());
        }
    }
    out
}

fn runtime_consumers_for_path(
    path: &str,
    reverse: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    if let Some(hits) = reverse.get(path) {
        found.extend(hits.iter().cloned());
    }
    let mut curr = rpartition_slash(path).0;
    while !curr.is_empty() {
        if let Some(hits) = reverse.get(curr) {
            found.extend(hits.iter().cloned());
        }
        curr = rpartition_slash(curr).0;
    }
    if let Some(hits) = reverse.get("") {
        found.extend(hits.iter().cloned());
    }
    found
}

fn is_doc_only_path(path: &str, graph: &TestGraphPolicy) -> bool {
    if !path.ends_with(".md") {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    if parts.contains(&"tests") || graph.doc_excluded_roots.contains(parts[0]) {
        return false;
    }
    if parts.len() == 1 || graph.doc_dirs.contains(parts[0]) {
        return true;
    }
    let last = parts[parts.len() - 1];
    !graph.doc_excluded_names.contains(last) && parts[..parts.len() - 1].contains(&"docs")
}

fn is_frontend_only_path(path: &str, graph: &TestGraphPolicy) -> bool {
    starts_with_any(path, &graph.frontend_prefixes)
        && !path.ends_with(".py")
        && !path.ends_with(".toml")
        && !is_doc_only_path(path, graph)
}

fn is_global_path(path: &str, checkout: &TestCheckout) -> bool {
    GLOBAL_NAMES.contains(&path)
        || checkout.graph.global_files.contains(path)
        || checkout.global_files.contains(path)
        || starts_with_any(path, &checkout.graph.global_prefixes)
}

fn package_local_tests(
    path: &str,
    test_dirs: &BTreeSet<String>,
    collectable: &BTreeSet<String>,
    include_root_tests: bool,
) -> BTreeSet<String> {
    let mut directory = rpartition_slash(path).0;
    while !directory.is_empty() {
        let tests_dir = if rpartition_slash(directory).1 == "tests" {
            directory.to_string()
        } else {
            format!("{directory}/tests")
        };
        if test_dirs.contains(&tests_dir) {
            let prefix = format!("{tests_dir}/");
            return collectable
                .iter()
                .filter(|t| t.starts_with(&prefix))
                .cloned()
                .collect();
        }
        directory = rpartition_slash(directory).0;
    }
    if include_root_tests && test_dirs.contains("tests") {
        return collectable
            .iter()
            .filter(|t| t.starts_with("tests/"))
            .cloned()
            .collect();
    }
    BTreeSet::new()
}

enum RuntimeEdgesResult {
    Edges(BTreeMap<String, BTreeSet<String>>, Vec<(String, String)>),
    Full(TestSelection),
}

fn build_runtime_edges(
    checkout: &TestCheckout,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
) -> RuntimeEdgesResult {
    let table = ModuleTable::build(&checkout.python_files, &checkout.top_packages);
    let (mut edges, missing_scopes) = fixture_dependency_edges(checkout, &table);
    for (rel, facts) in facts_by_file {
        if checkout.global_files.contains(rel) {
            continue;
        }
        if (facts.flags & FACT_SYNTAX_ERROR) != 0 {
            return RuntimeEdgesResult::Full(TestSelection {
                decision: "FULL".to_string(),
                reason: format!("syntax-error:{rel}"),
                tests: checkout.collectable.iter().cloned().collect(),
                diagnostics: vec![format!("head:{rel}:1: syntax error")],
            });
        }
        let deps = edges.entry(rel.clone()).or_default();
        for dep in &facts.imports {
            if !checkout.global_files.contains(dep) {
                deps.insert(dep.clone());
            }
        }
        deps.extend(facts.resources.iter().cloned());
    }
    RuntimeEdgesResult::Edges(edges, missing_scopes)
}

fn collect_tainted_and_diagnostics(
    reverse: &BTreeMap<String, BTreeSet<String>>,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
    missing_scopes: &[(String, String)],
) -> (BTreeSet<String>, Vec<String>) {
    let mut diagnostics: Vec<String> = missing_scopes
        .iter()
        .map(|(src, mod_name)| format!("head:{src}:0: missing declared fixture module: {mod_name}"))
        .collect();
    let mut tainted = BTreeSet::new();
    for (dep_path, consumers) in reverse {
        if !consumers.is_empty()
            && let Some(f_item) = facts_by_file.get(dep_path)
            && !f_item.unknown_sites.is_empty()
        {
            tainted.extend(consumers.iter().cloned());
            for (lineno, reason, expr) in &f_item.unknown_sites {
                diagnostics.push(format!("head:{dep_path}:{lineno}: {reason}: {expr}"));
            }
        }
    }
    for (src, _) in missing_scopes {
        if let Some(consumers) = reverse.get(src) {
            tainted.extend(consumers.iter().cloned());
        }
    }
    (tainted, diagnostics)
}

fn select_for_one_path(
    path: &str,
    checkout: &TestCheckout,
    reverse: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut runtime_hits = runtime_consumers_for_path(path, reverse);
    if path.ends_with("/conftest.py") {
        let prefix = format!("{}/", rpartition_slash(path).0);
        for t in &checkout.collectable {
            if t.starts_with(&prefix) {
                runtime_hits.insert(t.clone());
            }
        }
        return runtime_hits;
    }
    if checkout.collectable.contains(path) {
        runtime_hits.insert(path.to_string());
        return runtime_hits;
    }
    let local_hits = package_local_tests(path, &checkout.test_dirs, &checkout.collectable, false);
    let owner_hits = if local_hits.is_empty() {
        package_local_tests(path, &checkout.test_dirs, &checkout.collectable, true)
    } else {
        local_hits
    };
    runtime_hits.extend(owner_hits);
    runtime_hits
}

fn base_facts_available(universe: &Universe, git_ref: &str) -> bool {
    universe
        .run_git(&["ls-tree", "-r", "--name-only", "-z", git_ref])
        .is_ok()
}

fn select_impacted_tests(
    changed_paths: &[String],
    checkout: &TestCheckout,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
    base_available: bool,
) -> TestSelection {
    let mut seen = FxHashSet::default();
    let cleaned: Vec<String> = changed_paths
        .iter()
        .map(|p| p.trim_matches('/').to_string())
        .filter(|p| !p.is_empty() && seen.insert(p.clone()))
        .collect();
    if cleaned.is_empty() {
        return TestSelection {
            decision: "SKIP".to_string(),
            reason: "no-changed-files".to_string(),
            tests: Vec::new(),
            diagnostics: Vec::new(),
        };
    }
    for path in &cleaned {
        if !starts_with_any(path, &checkout.graph.excluded_prefixes)
            && is_global_path(path, checkout)
        {
            return TestSelection {
                decision: "FULL".to_string(),
                reason: format!("global-path:{path}"),
                tests: checkout.collectable.iter().cloned().collect(),
                diagnostics: Vec::new(),
            };
        }
    }

    let (edges, missing_scopes) = match build_runtime_edges(checkout, facts_by_file) {
        RuntimeEdgesResult::Edges(e, m) => (e, m),
        RuntimeEdgesResult::Full(sel) => return sel,
    };
    let reverse = propagate_test_consumers(&edges, &checkout.collectable);
    let (tainted, diagnostics) =
        collect_tainted_and_diagnostics(&reverse, facts_by_file, &missing_scopes);

    let graph = &checkout.graph;
    if cleaned.iter().all(|p| is_frontend_only_path(p, graph)) {
        return TestSelection {
            decision: "SKIP".to_string(),
            reason: "frontend-only".to_string(),
            tests: Vec::new(),
            diagnostics: Vec::new(),
        };
    }
    if cleaned
        .iter()
        .all(|p| is_doc_only_path(p, graph) && runtime_consumers_for_path(p, &reverse).is_empty())
    {
        return TestSelection {
            decision: "SKIP".to_string(),
            reason: "docs-only".to_string(),
            tests: Vec::new(),
            diagnostics: Vec::new(),
        };
    }

    let mut selected = BTreeSet::new();
    for path in &cleaned {
        if starts_with_any(path, &graph.excluded_prefixes) || is_frontend_only_path(path, graph) {
            continue;
        }
        if !checkout.all_files.contains(path) && !base_available {
            let mut out: Vec<String> = diagnostics
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            out.push(format!(
                "head:{path}: deleted path requires --base-ref to recover runtime impact"
            ));
            return TestSelection {
                decision: "FULL".to_string(),
                reason: "incomplete-impact".to_string(),
                tests: checkout.collectable.iter().cloned().collect(),
                diagnostics: out,
            };
        }
        selected.extend(select_for_one_path(path, checkout, &reverse));
    }

    let pins = tree_scan_pins(&checkout.collectable, facts_by_file, &graph.tree_scan_pins);
    selected.extend(tainted);
    selected.extend(pins);
    let final_tests: Vec<String> = selected
        .intersection(&checkout.collectable)
        .cloned()
        .collect();
    let final_diags: Vec<String> = diagnostics
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    TestSelection {
        decision: "SELECTED".to_string(),
        reason: "owner-tests".to_string(),
        tests: final_tests,
        diagnostics: final_diags,
    }
}

#[derive(Clone)]
struct InputClosure {
    files: std::sync::Arc<BTreeSet<String>>,
    unbounded: Option<String>,
}

fn input_closures(
    checkout: &TestCheckout,
    facts_by_file: &BTreeMap<String, FileTestFacts>,
) -> BTreeMap<String, InputClosure> {
    let all_arc = std::sync::Arc::clone(&checkout.all_files);
    let (edges, missing_scopes) = match build_runtime_edges(checkout, facts_by_file) {
        RuntimeEdgesResult::Edges(e, m) => (e, m),
        RuntimeEdgesResult::Full(sel) => {
            return checkout
                .collectable
                .iter()
                .map(|t| {
                    (
                        t.clone(),
                        InputClosure {
                            files: std::sync::Arc::clone(&all_arc),
                            unbounded: Some(sel.reason.clone()),
                        },
                    )
                })
                .collect();
        }
    };
    let reverse = propagate_test_consumers(&edges, &checkout.collectable);
    let (tainted, _) = collect_tainted_and_diagnostics(&reverse, facts_by_file, &missing_scopes);

    let mut unbounded: BTreeMap<String, String> = tainted
        .into_iter()
        .map(|t| (t, "unknown-dependency".to_string()))
        .collect();
    for test in tree_scan_pins(
        &checkout.collectable,
        facts_by_file,
        &checkout.graph.tree_scan_pins,
    ) {
        unbounded
            .entry(test)
            .or_insert_with(|| "tree-scan".to_string());
    }
    for (dep_path, consumers) in &reverse {
        if let Some(facts) = facts_by_file.get(dep_path)
            && (facts.flags & FACT_UNANCHORED_READ) != 0
        {
            for test in consumers {
                unbounded
                    .entry(test.clone())
                    .or_insert_with(|| format!("unanchored-read:{dep_path}"));
            }
        }
    }

    let graph = &checkout.graph;
    let mut bounded: BTreeMap<String, BTreeSet<String>> = checkout
        .collectable
        .iter()
        .map(|t| (t.clone(), BTreeSet::new()))
        .collect();
    for path in checkout.all_files.iter() {
        if starts_with_any(path, &graph.excluded_prefixes) {
            continue;
        }
        let impacted = if is_global_path(path, checkout) {
            checkout.collectable.clone()
        } else if is_frontend_only_path(path, graph)
            || (is_doc_only_path(path, graph)
                && runtime_consumers_for_path(path, &reverse).is_empty())
        {
            continue;
        } else {
            select_for_one_path(path, checkout, &reverse)
                .intersection(&checkout.collectable)
                .cloned()
                .collect()
        };
        for test in impacted {
            if let Some(set) = bounded.get_mut(&test) {
                set.insert(path.clone());
            }
        }
    }

    bounded
        .into_iter()
        .map(|(test, files)| {
            if let Some(reason) = unbounded.remove(&test) {
                (
                    test,
                    InputClosure {
                        files: std::sync::Arc::clone(&all_arc),
                        unbounded: Some(reason),
                    },
                )
            } else {
                (
                    test,
                    InputClosure {
                        files: std::sync::Arc::new(files),
                        unbounded: None,
                    },
                )
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Test cache key, store, plan, outcomes, and subcommands
// ---------------------------------------------------------------------------

struct CachePolicy {
    env: Vec<String>,
    uncacheable_markers: BTreeSet<String>,
}

impl CachePolicy {
    fn from_policy_text(policy_text: Option<&str>) -> Self {
        let mut uncacheable_markers = BTreeSet::new();
        uncacheable_markers.insert("flaky".to_string());
        let Ok(doc) = toml::from_str::<toml::Value>(policy_text.unwrap_or("")) else {
            return Self {
                env: Vec::new(),
                uncacheable_markers,
            };
        };
        let Some(table) = doc.get("test-cache").and_then(toml::Value::as_table) else {
            return Self {
                env: Vec::new(),
                uncacheable_markers,
            };
        };
        let mut env: Vec<String> = table
            .get("env")
            .and_then(toml::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        env.sort();
        if let Some(arr) = table
            .get("uncacheable-markers")
            .and_then(toml::Value::as_array)
        {
            for item in arr {
                if let Some(s) = item.as_str() {
                    uncacheable_markers.insert(s.to_string());
                }
            }
        }
        Self {
            env,
            uncacheable_markers,
        }
    }
}

fn is_test_path_arg(arg: &str) -> bool {
    arg.contains('/') || arg.contains("::") || arg.ends_with(".py")
}

fn normalize_pytest_args(args: &[String]) -> Vec<String> {
    let noise_re = Regex::new(r"^-(?:q+|v+|r[a-zA-Z]+|n\d+)$").unwrap();
    let mut kept = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        index += 1;
        let name = arg.split_once('=').map_or(arg.as_str(), |(n, _)| n);
        let mut value: Option<&str> = None;
        if !arg.contains('=')
            && (NOISE_WITH_VALUE.contains(&name) || TAKES_VALUE.contains(&name))
            && index < args.len()
        {
            value = Some(&args[index]);
            index += 1;
        }
        if NOISE_WITH_VALUE.contains(&name) || noise_re.is_match(arg) {
            continue;
        }
        let eq_val = arg.split_once('=').map_or("", |(_, v)| v);
        let effective_val = value.filter(|v| !v.is_empty()).unwrap_or(eq_val);
        if name == "-o" && effective_val.starts_with("junit_family") {
            continue;
        }
        if !arg.starts_with('-') && is_test_path_arg(arg) {
            continue;
        }
        kept.push(arg.clone());
        if let Some(v) = value {
            kept.push(v.to_string());
        }
    }
    kept
}

fn closure_digest(files: &BTreeSet<String>, digests: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for path in files {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(
            digests
                .get(path)
                .map_or("absent", String::as_str)
                .as_bytes(),
        );
        hasher.update(b"\0");
    }
    let mut out = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Exact key-order compact Python JSON matching `meizel/test_graph/cache_key.py::result_key`.
fn result_key(
    test: &str,
    lane: &str,
    normalized_args: &[String],
    environment: &BTreeMap<String, String>,
    tool: &str,
    files_digest: &str,
) -> String {
    let mut material = String::from("{\"schema\":");
    material.push_str(&py_json_str(SCHEMA));
    material.push_str(",\"tool\":");
    material.push_str(&py_json_str(tool));
    material.push_str(",\"test\":");
    material.push_str(&py_json_str(test));
    material.push_str(",\"lane\":");
    material.push_str(&py_json_str(lane));
    material.push_str(",\"args\":[");
    for (i, arg) in normalized_args.iter().enumerate() {
        if i > 0 {
            material.push(',');
        }
        material.push_str(&py_json_str(arg));
    }
    material.push_str("],\"environment\":[");
    for (i, (k, v)) in environment.iter().enumerate() {
        if i > 0 {
            material.push(',');
        }
        material.push('[');
        material.push_str(&py_json_str(k));
        material.push(',');
        material.push_str(&py_json_str(v));
        material.push(']');
    }
    material.push_str("],\"files\":");
    material.push_str(&py_json_str(files_digest));
    material.push('}');
    sha256_hex(material.as_bytes())
}

fn pass_key(key: &str) -> String {
    format!("{PASS_PREFIX}{key}")
}

fn encode_pass(day: &str, run: &str) -> String {
    format!(
        "{{\"day\":{},\"run\":{}}}",
        py_json_str(day),
        py_json_str(run)
    )
}

fn decode_pass(value: &str) -> Option<serde_json::Map<String, serde_json::Value>> {
    let val: serde_json::Value = serde_json::from_str(value).ok()?;
    match val {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

fn is_fresh(value: &str, today: &str, ttl_days: i64) -> bool {
    let Some(record) = decode_pass(value) else {
        return false;
    };
    let Some(day) = record.get("day").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let (Some(today_jdn), Some(day_jdn)) = (date_to_jdn(today), date_to_jdn(day)) else {
        return false;
    };
    today_jdn - day_jdn <= ttl_days
}

struct TestPlan {
    keys: BTreeMap<String, String>,
    skippable: Vec<String>,
    run: Vec<String>,
    uncacheable: BTreeMap<String, String>,
    unbounded: BTreeMap<String, String>,
}

impl TestPlan {
    fn as_json(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert(
            "keys".to_string(),
            JsonVal::Obj(
                self.keys
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonVal::Str(v.clone())))
                    .collect(),
            ),
        );
        obj.insert(
            "run".to_string(),
            JsonVal::Arr(self.run.iter().cloned().map(JsonVal::Str).collect()),
        );
        obj.insert("schema".to_string(), JsonVal::Str(SCHEMA.to_string()));
        obj.insert(
            "skippable".to_string(),
            JsonVal::Arr(self.skippable.iter().cloned().map(JsonVal::Str).collect()),
        );
        obj.insert(
            "unbounded".to_string(),
            JsonVal::Obj(
                self.unbounded
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonVal::Str(v.clone())))
                    .collect(),
            ),
        );
        obj.insert(
            "uncacheable".to_string(),
            JsonVal::Obj(
                self.uncacheable
                    .iter()
                    .map(|(k, v)| (k.clone(), JsonVal::Str(v.clone())))
                    .collect(),
            ),
        );
        format_py_json(&JsonVal::Obj(obj), JsonFmt::Pretty)
    }
}

fn host_closures(
    base: &Path,
    rel: &str,
    tree: &std::sync::Arc<BTreeSet<String>>,
) -> Result<BTreeMap<String, InputClosure>, String> {
    let doc = read_json_at(base, rel)?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{rel}: closures must be a JSON object"))?;
    let all_arc = std::sync::Arc::clone(tree);
    let mut closures = BTreeMap::new();
    for (test, entry) in obj {
        let entry_obj = entry.as_object();
        let reason = entry_obj
            .and_then(|m| m.get("unbounded"))
            .and_then(serde_json::Value::as_str);
        let files = entry_obj
            .and_then(|m| m.get("files"))
            .and_then(serde_json::Value::as_array);
        if let Some(r) = reason {
            closures.insert(
                test.clone(),
                InputClosure {
                    files: std::sync::Arc::clone(&all_arc),
                    unbounded: Some(r.to_string()),
                },
            );
        } else if let Some(arr) = files {
            let set: BTreeSet<String> = arr
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect();
            closures.insert(
                test.clone(),
                InputClosure {
                    files: std::sync::Arc::new(set),
                    unbounded: None,
                },
            );
        } else {
            return Err(format!(
                "{rel}: {test}: expected {{files: [...]}} or {{unbounded: reason}}"
            ));
        }
    }
    Ok(closures)
}

fn build_environment(
    host_env: &BTreeMap<String, String>,
    policy: &CachePolicy,
    extra: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut env = host_env.clone();
    for name in &policy.env {
        env.entry(format!("env:{name}"))
            .or_insert_with(|| std::env::var(name).unwrap_or_default());
    }
    for item in extra {
        let Some((name, value)) = item.split_once('=') else {
            return Err(format!("--env {item}: expected NAME=VALUE"));
        };
        if name.is_empty() {
            return Err(format!("--env {item}: expected NAME=VALUE"));
        }
        env.insert(format!("extra:{name}"), value.to_string());
    }
    Ok(env)
}

#[allow(clippy::too_many_arguments)]
fn run_cache_plan(
    universe: &Universe,
    base: &Path,
    lane: &str,
    tests_file: Option<&str>,
    closures_file: Option<&str>,
    pytest_arg: &[String],
    extra_env: &[String],
    ttl_days: i64,
    today: &str,
    host_env: &BTreeMap<String, String>,
    scanner_digest: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    if lane != "static" && lane != "native" {
        return Err(format!(
            "invalid --lane {lane:?} (expected static or native)"
        ));
    }
    if universe.git_common_dir().is_none() {
        return Err(format!(
            "{}: the test cache needs a git checkout",
            universe.root.display()
        ));
    }
    let state = load_test_graph_state(universe, scanner_digest, None, true)?;
    let lanes = load_lanes_with_state(universe, scanner_digest, &state, true)?;
    let in_lane = if lane == "static" {
        &lanes.static_tests
    } else {
        &lanes.native_tests
    };
    let tests: BTreeSet<String> = match tests_file {
        Some(tf) => read_lines(base, tf)?
            .into_iter()
            .filter(|line| state.checkout.collectable.contains(line))
            .collect(),
        None => in_lane.clone(),
    };
    let closures = match closures_file {
        Some(cf) => host_closures(base, cf, &state.checkout.all_files)?,
        None => input_closures(&state.checkout, &state.facts),
    };
    let policy_text = universe.load_text(POLICY_FILE).ok();
    let policy = CachePolicy::from_policy_text(policy_text.as_deref());
    let passes: FxHashSet<String> = cache_items(universe, PASS_PREFIX)
        .into_iter()
        .filter(|(_, value)| is_fresh(value, today, ttl_days))
        .filter_map(|(key, _)| key.strip_prefix(PASS_PREFIX).map(str::to_string))
        .collect();
    let environment = build_environment(host_env, &policy, extra_env)?;
    let norm_args = normalize_pytest_args(pytest_arg);
    let native_reasons: FxHashMap<&str, &str> = lanes
        .reasons
        .iter()
        .map(|(t, r)| (t.as_str(), r.as_str()))
        .collect();

    let mut keys = BTreeMap::new();
    let mut uncacheable = BTreeMap::new();
    let mut unbounded = BTreeMap::new();
    let mut skippable = Vec::new();
    let mut memo: FxHashMap<BTreeSet<String>, String> = FxHashMap::default();
    let mut all_digest: Option<String> = None;

    for test in &tests {
        let reason = if lanes.native_tests.contains(test) {
            Some(format!(
                "native-lane:{}",
                native_reasons.get(test.as_str()).copied().unwrap_or("")
            ))
        } else if let Some(test_facts) = state.facts.get(test) {
            test_facts
                .markers
                .iter()
                .find(|m| policy.uncacheable_markers.contains(*m))
                .map(|m| format!("marker:{m}"))
        } else {
            Some("no-facts".to_string())
        };
        let closure = closures.get(test);
        if reason.is_some() || closure.is_none() {
            uncacheable.insert(
                test.clone(),
                reason.unwrap_or_else(|| "no-closure".to_string()),
            );
            continue;
        }
        let closure = closure.unwrap();
        if let Some(ref ub) = closure.unbounded {
            unbounded.insert(test.clone(), ub.clone());
        }
        let files_digest = if std::sync::Arc::ptr_eq(&closure.files, &state.checkout.all_files)
            || closure.files.as_ref() == state.checkout.all_files.as_ref()
        {
            all_digest
                .get_or_insert_with(|| closure_digest(&state.checkout.all_files, &state.digests))
                .clone()
        } else if let Some(hit) = memo.get(closure.files.as_ref()) {
            hit.clone()
        } else {
            let d = closure_digest(closure.files.as_ref(), &state.digests);
            memo.insert(closure.files.as_ref().clone(), d.clone());
            d
        };
        let key = result_key(
            test,
            lane,
            &norm_args,
            &environment,
            scanner_digest,
            &files_digest,
        );
        if passes.contains(&key) {
            skippable.push(test.clone());
        }
        keys.insert(test.clone(), key);
    }

    let skipped_set: FxHashSet<&str> = skippable.iter().map(String::as_str).collect();
    let run = tests
        .iter()
        .filter(|t| !skipped_set.contains(t.as_str()))
        .cloned()
        .collect();
    let plan = TestPlan {
        keys,
        skippable,
        run,
        uncacheable,
        unbounded,
    };
    Ok((0, vec![plan.as_json()], Vec::new()))
}

fn read_plan(base: &Path, rel: &str) -> Result<TestPlan, String> {
    let doc = read_json_at(base, rel)?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{rel}: a plan is a JSON object"))?;
    let keys_obj = obj
        .get("keys")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| format!("{rel}: the plan has no keys"))?;
    let str_val = |v: &serde_json::Value| -> String {
        match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    };
    let keys = keys_obj
        .iter()
        .map(|(k, v)| (k.clone(), str_val(v)))
        .collect();
    let skippable = obj
        .get("skippable")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();
    let run = obj
        .get("run")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().map(str_val).collect())
        .unwrap_or_default();
    let uncacheable = obj
        .get("uncacheable")
        .and_then(serde_json::Value::as_object)
        .map(|m| m.iter().map(|(k, v)| (k.clone(), str_val(v))).collect())
        .unwrap_or_default();
    let unbounded = obj
        .get("unbounded")
        .and_then(serde_json::Value::as_object)
        .map(|m| m.iter().map(|(k, v)| (k.clone(), str_val(v))).collect())
        .unwrap_or_default();
    Ok(TestPlan {
        keys,
        skippable,
        run,
        uncacheable,
        unbounded,
    })
}

fn attr_value(
    tag: &BytesStart<'_>,
    key: &[u8],
    decoder: quick_xml::encoding::Decoder,
) -> Option<String> {
    for attr in tag.attributes().flatten() {
        if attr.key.as_ref() == key {
            return attr
                .decode_and_unescape_value(decoder)
                .ok()
                .map(|c| c.into_owned());
        }
    }
    None
}

fn case_file(
    tag: &BytesStart<'_>,
    decoder: quick_xml::encoding::Decoder,
    tests: &BTreeSet<String>,
    by_module: &FxHashMap<String, String>,
) -> Option<String> {
    let named = attr_value(tag, b"file", decoder).unwrap_or_default();
    let named = named.strip_prefix("./").unwrap_or(&named);
    if tests.contains(named) {
        return Some(named.to_string());
    }
    let classname = attr_value(tag, b"classname", decoder).unwrap_or_default();
    if classname.is_empty()
        && let Some(name) = attr_value(tag, b"name", decoder)
        && tests.contains(&name)
    {
        return Some(name);
    }
    let parts: Vec<&str> = classname.split('.').collect();
    for end in (1..=parts.len()).rev() {
        let prefix = parts[..end].join(".");
        if let Some(owner) = by_module.get(&prefix) {
            return Some(owner.clone());
        }
    }
    None
}

fn outcomes_from_junit(
    texts: &[String],
    tests: &BTreeSet<String>,
) -> Result<BTreeMap<String, String>, String> {
    let by_module: FxHashMap<String, String> = tests
        .iter()
        .map(|t| {
            (
                t.strip_suffix(".py").unwrap_or(t).replace('/', "."),
                t.clone(),
            )
        })
        .collect();
    let mut seen: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    for text in texts {
        let mut reader = Reader::from_str(text);
        let decoder = reader.decoder();
        let mut current_owner: Option<String> = None;
        let mut current_verdict: &'static str = "passed";
        let mut in_testcase = false;
        let mut child_depth: usize = 0;

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let name = e.name();
                    if !in_testcase {
                        if name.as_ref() == b"testcase" {
                            in_testcase = true;
                            child_depth = 0;
                            current_owner = case_file(&e, decoder, tests, &by_module);
                            current_verdict = "passed";
                        }
                    } else {
                        child_depth += 1;
                        if child_depth == 1 {
                            match name.as_ref() {
                                b"failure" | b"error" => current_verdict = "failed",
                                b"skipped" if current_verdict != "failed" => {
                                    current_verdict = "skipped";
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Ok(Event::Empty(e)) => {
                    let name = e.name();
                    if !in_testcase {
                        if name.as_ref() == b"testcase"
                            && let Some(owner) = case_file(&e, decoder, tests, &by_module)
                        {
                            seen.entry(owner).or_default().insert("passed");
                        }
                    } else if child_depth == 0 {
                        match name.as_ref() {
                            b"failure" | b"error" => current_verdict = "failed",
                            b"skipped" if current_verdict != "failed" => {
                                current_verdict = "skipped";
                            }
                            _ => {}
                        }
                    }
                }
                Ok(Event::End(e)) => {
                    if in_testcase {
                        if child_depth == 0 && e.name().as_ref() == b"testcase" {
                            if let Some(owner) = current_owner.take() {
                                seen.entry(owner).or_default().insert(current_verdict);
                            }
                            in_testcase = false;
                        } else {
                            child_depth = child_depth.saturating_sub(1);
                        }
                    }
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(err) => return Err(format!("invalid junit XML: {err}")),
            }
        }
    }
    Ok(seen
        .into_iter()
        .map(|(owner, verdicts)| {
            let v = if verdicts.contains("failed") {
                "failed"
            } else if verdicts.contains("passed") {
                "passed"
            } else {
                "skipped"
            };
            (owner, v.to_string())
        })
        .collect())
}

fn read_outcomes(
    base: &Path,
    plan: &TestPlan,
    junit: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut known: BTreeSet<String> = plan.keys.keys().cloned().collect();
    known.extend(plan.uncacheable.keys().cloned());
    let mut texts = Vec::with_capacity(junit.len());
    for path in junit {
        texts.push(read_text_at(base, path)?);
    }
    outcomes_from_junit(&texts, &known)
}

fn run_cache_record(
    universe: &Universe,
    base: &Path,
    plan_path: &str,
    junit: &[String],
    run: &str,
    today: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let plan = read_plan(base, plan_path)?;
    let outcomes = read_outcomes(base, &plan, junit)?;
    let recorded: Vec<String> = plan
        .keys
        .keys()
        .filter(|t| outcomes.get(*t).map(String::as_str) == Some("passed"))
        .cloned()
        .collect();
    let mut entries = BTreeMap::new();
    let payload = encode_pass(today, run);
    for test in &recorded {
        entries.insert(pass_key(&plan.keys[test]), payload.clone());
    }
    cache_put_many(universe, &entries);
    let mut obj = BTreeMap::new();
    obj.insert("recorded".to_string(), JsonVal::Int(recorded.len() as i64));
    obj.insert(
        "tests".to_string(),
        JsonVal::Arr(recorded.into_iter().map(JsonVal::Str).collect()),
    );
    Ok((
        0,
        vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Default)],
        Vec::new(),
    ))
}

fn by_reason<'a, I: IntoIterator<Item = &'a str>>(reasons: I) -> BTreeMap<String, JsonVal> {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for reason in reasons {
        let head = reason.split_once(':').map_or(reason, |(h, _)| h);
        *counts.entry(head.to_string()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(k, v)| (k, JsonVal::Int(v)))
        .collect()
}

fn read_durations(base: &Path, path: Option<&str>) -> Result<BTreeMap<String, f64>, String> {
    let Some(rel) = path else {
        return Ok(BTreeMap::new());
    };
    let doc = read_json_at(base, rel)?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{rel}: durations are a JSON object of seconds by test file"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(secs) = v.as_f64() {
            out.insert(k.clone(), secs);
        }
    }
    Ok(out)
}

fn run_cache_report(
    base: &Path,
    plan_path: &str,
    junit: &[String],
    durations_path: Option<&str>,
    strict: bool,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let plan = read_plan(base, plan_path)?;
    let outcomes = read_outcomes(base, &plan, junit)?;
    let durations = read_durations(base, durations_path)?;
    let passed: Vec<&String> = plan
        .skippable
        .iter()
        .filter(|t| outcomes.get(*t).map(String::as_str) == Some("passed"))
        .collect();
    let would_skip_failed: Vec<String> = plan
        .skippable
        .iter()
        .filter(|t| outcomes.get(*t).map(String::as_str) == Some("failed"))
        .cloned()
        .collect();
    let would_skip_not_run: Vec<String> = plan
        .skippable
        .iter()
        .filter(|t| !outcomes.contains_key(*t))
        .cloned()
        .collect();
    let saved_seconds: f64 = passed
        .iter()
        .map(|t| durations.get(*t).copied().unwrap_or(0.0))
        .sum();
    let failed_non_empty = !would_skip_failed.is_empty();

    let mut obj = BTreeMap::new();
    obj.insert("saved_seconds".to_string(), JsonVal::Float(saved_seconds));
    obj.insert(
        "unbounded".to_string(),
        JsonVal::Obj(by_reason(plan.unbounded.values().map(String::as_str))),
    );
    obj.insert(
        "uncacheable".to_string(),
        JsonVal::Obj(by_reason(plan.uncacheable.values().map(String::as_str))),
    );
    obj.insert(
        "would_skip".to_string(),
        JsonVal::Int(plan.skippable.len() as i64),
    );
    obj.insert(
        "would_skip_failed".to_string(),
        JsonVal::Arr(would_skip_failed.into_iter().map(JsonVal::Str).collect()),
    );
    obj.insert(
        "would_skip_not_run".to_string(),
        JsonVal::Arr(would_skip_not_run.into_iter().map(JsonVal::Str).collect()),
    );
    obj.insert(
        "would_skip_passed".to_string(),
        JsonVal::Int(passed.len() as i64),
    );
    let code = if strict && failed_non_empty { 1 } else { 0 };
    Ok((
        code,
        vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Pretty)],
        Vec::new(),
    ))
}

fn run_cache_export(
    universe: &Universe,
    today: &str,
    ttl_days: i64,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let mut lines = Vec::new();
    for (key, value) in cache_items(universe, PASS_PREFIX) {
        if is_fresh(&value, today, ttl_days) {
            let mut obj = BTreeMap::new();
            obj.insert(
                "k".to_string(),
                JsonVal::Str(key.strip_prefix(PASS_PREFIX).unwrap_or(&key).to_string()),
            );
            obj.insert("v".to_string(), JsonVal::Str(value));
            lines.push(format_py_json(&JsonVal::Obj(obj), JsonFmt::Default));
        }
    }
    Ok((0, lines, Vec::new()))
}

fn run_cache_import(
    universe: &Universe,
    base: &Path,
    file: &str,
    today: &str,
    ttl_days: i64,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let mut entries = BTreeMap::new();
    for line in read_lines(base, file)? {
        let Ok(item) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(obj) = item.as_object() else {
            continue;
        };
        let (Some(k), Some(v)) = (
            obj.get("k").and_then(serde_json::Value::as_str),
            obj.get("v").and_then(serde_json::Value::as_str),
        ) else {
            continue;
        };
        if decode_pass(v).is_some() && is_fresh(v, today, ttl_days) {
            entries.insert(pass_key(k), v.to_string());
        }
    }
    let count = entries.len() as i64;
    cache_put_many(universe, &entries);
    let mut obj = BTreeMap::new();
    obj.insert("imported".to_string(), JsonVal::Int(count));
    Ok((
        0,
        vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Default)],
        Vec::new(),
    ))
}

fn run_cache_prune(
    universe: &Universe,
    today: &str,
    ttl_days: i64,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let stale: Vec<String> = cache_items(universe, PASS_PREFIX)
        .into_iter()
        .filter(|(_, value)| !is_fresh(value, today, ttl_days))
        .map(|(key, _)| key)
        .collect();
    let count = stale.len() as i64;
    cache_delete_many(universe, &stale);
    let mut obj = BTreeMap::new();
    obj.insert("pruned".to_string(), JsonVal::Int(count));
    Ok((
        0,
        vec![format_py_json(&JsonVal::Obj(obj), JsonFmt::Default)],
        Vec::new(),
    ))
}
