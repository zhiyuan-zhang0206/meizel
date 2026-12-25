use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};

use crate::model::{py_repr, within};
use crate::py_json::{PyJson, format_pretty};
use crate::roles::select_packages;
use crate::universe::{MANIFEST, Universe};

pub const HARD_CEILING: usize = 1000;
pub const DIRECTORY_CEILING: usize = 20;

const SOURCE_KINDS: &[&str] = &["python-lines", "directory-entries"];
const POOL_KINDS: &[&str] = &[
    "memory-markdown-files",
    "memory-subdirectories",
    "memory-note-characters",
    "memory-index-characters",
];
const PROVENANCE_FIELDS: &[&str] = &[
    "producer",
    "source_revision",
    "snapshot",
    "root",
    "inventory",
    "units",
    "effective_limits",
    "changed_root",
    "changed_snapshot",
];

#[derive(Debug, Clone)]
pub struct BudgetRow {
    pub kind: String,
    pub location: String,
    pub current: usize,
    pub limit: usize,
    pub changed: bool,
    pub source: String,
}

impl BudgetRow {
    fn remaining(&self) -> isize {
        self.limit as isize - self.current as isize
    }
    fn attention(&self) -> bool {
        self.changed && self.remaining() * 10 <= self.limit as isize
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub owner: String,
    pub rows: Vec<BudgetRow>,
    pub expected_kinds: Vec<String>,
    pub provenance: BTreeMap<String, String>,
    pub unavailable: BTreeMap<String, String>,
}

impl Snapshot {
    fn missing_kinds(&self) -> Vec<String> {
        let mut expected: BTreeSet<String> = self.expected_kinds.iter().cloned().collect();
        let req = if self.owner == "memory-pool" {
            POOL_KINDS
        } else if self.owner == "source" {
            SOURCE_KINDS
        } else {
            &[]
        };
        for k in req {
            expected.insert((*k).to_string());
        }
        let provided: FxHashSet<&str> = self.rows.iter().map(|r| r.kind.as_str()).collect();
        expected
            .into_iter()
            .filter(|k| !provided.contains(k.as_str()))
            .collect()
    }

    fn missing_provenance(&self) -> Vec<&'static str> {
        PROVENANCE_FIELDS
            .iter()
            .copied()
            .filter(|k| {
                let v = self
                    .provenance
                    .get(*k)
                    .map(|s| s.trim().to_lowercase())
                    .unwrap_or_default();
                matches!(v.as_str(), "" | "unknown" | "not-provided" | "unavailable")
            })
            .collect()
    }

    fn coverage(&self) -> &'static str {
        if self.rows.is_empty() && !self.unavailable.is_empty() {
            return "unavailable";
        }
        if self.rows.is_empty()
            || self.expected_kinds.is_empty()
            || !self.missing_kinds().is_empty()
            || !self.missing_provenance().is_empty()
            || !self.unavailable.is_empty()
        {
            return "partial";
        }
        "complete"
    }
}

/// Exact Python `str.splitlines()` count (splits on \n, \r\n, \r, \v, \f, \x1c-\x1e, \x85, \u2028, \u2029).
pub fn py_splitlines_count(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    let mut chars = text.chars().peekable();
    let mut saw_content = false;
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                count += 1;
                saw_content = false;
            }
            '\n' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{0085}' | '\u{2028}'
            | '\u{2029}' => {
                count += 1;
                saw_content = false;
            }
            _ => {
                saw_content = true;
            }
        }
    }
    if saw_content {
        count += 1;
    }
    count
}

fn cell(text: &str) -> String {
    text.replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('|', "\\|")
}

fn render_table(rows: &[BudgetRow]) -> String {
    let with_source = rows.iter().any(|r| !r.source.is_empty());
    let mut lines = if with_source {
        vec![
            "| Kind | Location | Current | Limit | Remaining | Changed | Source |".to_string(),
            "| --- | --- | ---: | ---: | ---: | --- | --- |".to_string(),
        ]
    } else {
        vec![
            "| Kind | Location | Current | Limit | Remaining | Changed |".to_string(),
            "| --- | --- | ---: | ---: | ---: | --- |".to_string(),
        ]
    };
    let mut sorted: Vec<&BudgetRow> = rows.iter().collect();
    sorted.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.location.cmp(&b.location))
            .then(a.source.cmp(&b.source))
    });
    for row in sorted {
        let marker = if row.attention() {
            "**yes**"
        } else if row.changed {
            "yes"
        } else {
            "no"
        };
        if with_source {
            lines.push(format!(
                "| {} | {} | {} | {} | {} | {marker} | {} |",
                cell(&row.kind),
                cell(&row.location),
                row.current,
                row.limit,
                row.remaining(),
                cell(&row.source)
            ));
        } else {
            lines.push(format!(
                "| {} | {} | {} | {} | {} | {marker} |",
                cell(&row.kind),
                cell(&row.location),
                row.current,
                row.limit,
                row.remaining()
            ));
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn py_repr_str_tuple(items: &[String]) -> String {
    if items.is_empty() {
        return "()".to_string();
    }
    if items.len() == 1 {
        return format!("({},)", py_repr(&items[0]));
    }
    format!(
        "({})",
        items
            .iter()
            .map(|s| py_repr(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn py_repr_str_list(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| py_repr(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn py_repr_str_dict(map: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        map.iter()
            .map(|(k, v)| format!("{}: {}", py_repr(k), py_repr(v)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn render_snapshots(snapshots: &[Snapshot], attention_only: bool) -> String {
    let mut rows = Vec::new();
    let mut descriptions = Vec::new();
    for (idx, snap) in snapshots.iter().enumerate() {
        let num = idx + 1;
        let selected: Vec<&BudgetRow> = snap
            .rows
            .iter()
            .filter(|r| !attention_only || r.attention())
            .collect();
        if attention_only && selected.is_empty() {
            continue;
        }
        let mut lines = vec![format!(
            "Source {num}: owner={}; coverage={}",
            py_repr(&snap.owner),
            snap.coverage()
        )];
        let mut seen_keys = BTreeSet::new();
        for k in PROVENANCE_FIELDS {
            seen_keys.insert(*k);
            let v = snap
                .provenance
                .get(*k)
                .map(|s| s.as_str())
                .unwrap_or("not-provided");
            lines.push(format!("- {k}: {}", py_repr(v)));
        }
        for (k, v) in &snap.provenance {
            if !seen_keys.contains(k.as_str()) {
                lines.push(format!("- {k}: {}", py_repr(v)));
            }
        }
        lines.push(format!(
            "- declared expected kinds: {}",
            py_repr_str_tuple(&snap.expected_kinds)
        ));
        let mut provided: Vec<String> = snap
            .rows
            .iter()
            .map(|r| r.kind.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        provided.sort();
        lines.push(format!("- provided kinds: {}", py_repr_str_list(&provided)));
        let missing = snap.missing_kinds();
        lines.push(format!(
            "- missing kinds: {}",
            if missing.is_empty() {
                "none declared missing".to_string()
            } else {
                missing.join(", ")
            }
        ));
        lines.push(format!(
            "- unavailable: {}",
            py_repr_str_dict(&snap.unavailable)
        ));
        let mut d = lines.join("\n");
        d.push('\n');
        descriptions.push(d);
        for r in selected {
            let mut copy = r.clone();
            copy.source = format!("{num}:{}", snap.owner);
            rows.push(copy);
        }
    }
    let pool: Vec<&str> = snapshots
        .iter()
        .filter(|s| s.owner == "memory-pool")
        .map(|s| s.coverage())
        .collect();
    let pool_cov = if pool.is_empty() {
        "not-provided".to_string()
    } else {
        pool.join(", ")
    };
    format!(
        "Memory-pool coverage: {pool_cov} (report only).\n{}\n{}",
        descriptions.join("\n"),
        render_table(&rows)
    )
}

fn py_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c if (c as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

fn source_snapshot(
    universe: &Universe,
    roles: &BTreeMap<String, Vec<String>>,
    changed: &FxHashSet<String>,
    py_texts: &FxHashMap<String, String>,
) -> Snapshot {
    let scopes = select_packages(roles, &["application", "standalone", "tests", "tooling"]);
    let py_files: Vec<&String> = universe
        .files_sorted
        .iter()
        .filter(|name| {
            name.ends_with(".py")
                && scopes.iter().any(|scope| {
                    let selected = if within(name, scope) {
                        Some(name.as_str())
                    } else if within(scope, name) {
                        Some(scope.as_str())
                    } else {
                        None
                    };
                    match selected {
                        None => false,
                        Some(s) => !s
                            .split('/')
                            .any(|p| p.starts_with('.') || p == "__pycache__" || p == "migrations"),
                    }
                })
        })
        .collect();

    let py_rows: Vec<BudgetRow> = py_files
        .par_iter()
        .filter_map(|name| {
            let owned;
            let text: &str = if let Some(cached) = py_texts.get(name.as_str()) {
                cached.as_str()
            } else {
                owned = universe.load_text(name).ok()?;
                owned.as_str()
            };
            Some(BudgetRow {
                kind: "python-lines".to_string(),
                location: (*name).clone(),
                current: py_splitlines_count(text),
                limit: HARD_CEILING,
                changed: changed.contains(name.as_str()),
                source: String::new(),
            })
        })
        .collect();

    // Directory direct entries from raw git ls-files -z (excluding meizel.toml)
    let mut children: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
    for raw in universe.raw_ls_files.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(name) = std::str::from_utf8(raw) else {
            continue;
        };
        let fname = name.rsplit('/').next().unwrap_or(name);
        if fname == MANIFEST {
            continue;
        }
        let parts: Vec<&str> = name.split('/').collect();
        for depth in 0..parts.len() {
            let dir = parts[..depth].join("/");
            children
                .entry(dir)
                .or_default()
                .insert(parts[depth].to_string());
        }
    }
    let mut rows = py_rows;
    for (dir, set) in children {
        if dir.is_empty() {
            continue;
        }
        let is_changed = changed.iter().any(|p| within(p, &dir));
        rows.push(BudgetRow {
            kind: "directory-entries".to_string(),
            location: dir,
            current: set.len(),
            limit: DIRECTORY_CEILING,
            changed: is_changed,
            source: String::new(),
        });
    }

    rows.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.location.cmp(&b.location)));
    let payload = format!(
        "[{}]",
        rows.iter()
            .map(|r| format!(
                "[{}, {}, {}, {}, {}]",
                py_json_str(&r.kind),
                py_json_str(&r.location),
                r.current,
                r.limit,
                if r.changed { "true" } else { "false" }
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut hasher = Sha256::new();
    hasher.update(payload.as_bytes());
    let identity = format!("{:x}", hasher.finalize());
    let rev = universe.git_head_rev();
    let root_str = universe.root.to_string_lossy().to_string();

    let mut prov = BTreeMap::new();
    prov.insert(
        "producer".to_string(),
        "meizel/source-budgets/v1".to_string(),
    );
    prov.insert("source_revision".to_string(), rev);
    prov.insert("root".to_string(), root_str.clone());
    prov.insert("snapshot".to_string(), identity.clone());
    prov.insert("changed_root".to_string(), root_str);
    prov.insert("changed_snapshot".to_string(), identity);
    prov.insert(
        "inventory".to_string(),
        "tracked regular Python/worktree text; tracked Git direct entries; measurement hash"
            .to_string(),
    );
    prov.insert(
        "units".to_string(),
        "python-lines=splitlines; directory-entries=tracked direct entries".to_string(),
    );
    prov.insert(
        "effective_limits".to_string(),
        format!("budget_plans: HARD_CEILING={HARD_CEILING}; DIRECTORY_CEILING={DIRECTORY_CEILING}"),
    );

    Snapshot {
        owner: "source".to_string(),
        rows,
        expected_kinds: SOURCE_KINDS.iter().map(|s| (*s).to_string()).collect(),
        provenance: prov,
        unavailable: BTreeMap::new(),
    }
}

fn decode_snapshot(text: &str) -> Result<Snapshot, String> {
    let val: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "expected meizel.budgets/v1 snapshot".to_string())?;
    if obj.get("schema").and_then(|v| v.as_str()) != Some("meizel.budgets/v1") {
        return Err("expected meizel.budgets/v1 snapshot".to_string());
    }
    let owner = obj
        .get("owner")
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "snapshot requires an owner string and rows array".to_string())
        })
        .transpose()?
        .unwrap_or("unattributed")
        .to_string();
    let rows_val = obj
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "snapshot requires an owner string and rows array".to_string())?;
    let mut rows = Vec::new();
    for rv in rows_val {
        let ro = rv
            .as_object()
            .ok_or_else(|| "budget row must be an object".to_string())?;
        let kind = ro
            .get("kind")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "budget kind and location must be nonempty strings".to_string())?
            .to_string();
        let location = ro
            .get("location")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "budget kind and location must be nonempty strings".to_string())?
            .to_string();
        let current = ro.get("current").and_then(|v| v.as_u64()).ok_or_else(|| {
            "budget current must be nonnegative and limit positive integers".to_string()
        })? as usize;
        let limit = ro
            .get("limit")
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0)
            .ok_or_else(|| {
                "budget current must be nonnegative and limit positive integers".to_string()
            })? as usize;
        let changed = ro
            .get("changed")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "budget changed must be a boolean".to_string())?;
        rows.push(BudgetRow {
            kind,
            location,
            current,
            limit,
            changed,
            source: String::new(),
        });
    }
    let read_str_map = |key: &str| -> Result<BTreeMap<String, String>, String> {
        let Some(v) = obj.get(key) else {
            return Ok(BTreeMap::new());
        };
        let o = v
            .as_object()
            .ok_or_else(|| format!("{key} must be an object"))?;
        let mut m = BTreeMap::new();
        for (k, iv) in o {
            let s = iv
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("{key} values must be nonempty strings"))?;
            m.insert(k.clone(), s.to_string());
        }
        Ok(m)
    };
    let provenance = read_str_map("provenance")?;
    for (orig, claim) in [("root", "changed_root"), ("snapshot", "changed_snapshot")] {
        if let (Some(a), Some(b)) = (provenance.get(orig), provenance.get(claim))
            && a != b
        {
            return Err(format!("{claim} does not match {orig}"));
        }
    }
    let unavailable = read_str_map("unavailable")?;
    let expected_kinds = match obj.get("expected_kinds") {
        None => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "expected_kinds must be an array".to_string())?;
            let mut ks = Vec::new();
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| "expected kinds must be nonempty strings".to_string())?;
                ks.push(s.to_string());
            }
            ks
        }
    };
    Ok(Snapshot {
        owner,
        rows,
        expected_kinds,
        provenance,
        unavailable,
    })
}

pub fn emit(
    universe: &Universe,
    roles: &BTreeMap<String, Vec<String>>,
    changed: Option<&FxHashSet<String>>,
    inputs: &[String],
    py_texts: &FxHashMap<String, String>,
) -> (Vec<String>, Vec<String>, Option<String>) {
    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();
    let empty = FxHashSet::default();
    let changed_ref = changed.unwrap_or(&empty);
    let mut snapshots = vec![source_snapshot(universe, roles, changed_ref, py_texts)];
    for name in inputs {
        match universe
            .load_text(name)
            .map_err(|e| e.to_string())
            .and_then(|t| decode_snapshot(&t))
        {
            Ok(s) => snapshots.push(s),
            Err(reason) => {
                let mut unavail = BTreeMap::new();
                unavail.insert(name.clone(), reason);
                snapshots.push(Snapshot {
                    owner: format!("input:{name}"),
                    rows: Vec::new(),
                    expected_kinds: Vec::new(),
                    provenance: BTreeMap::new(),
                    unavailable: unavail,
                });
            }
        }
    }

    let table = render_snapshots(&snapshots, false);
    let out_path = universe.root.join(".cache/meizel/budgets.md");
    let saved_md = match out_path
        .parent()
        .map(fs::create_dir_all)
        .unwrap_or(Ok(()))
        .and_then(|()| fs::write(&out_path, &table))
    {
        Ok(()) => {
            stdout_lines.push(
                "meizel: budget headroom: .cache/meizel/budgets.md (full table, report only)"
                    .to_string(),
            );
            Some(table)
        }
        Err(e) => {
            stderr_lines.push(format!(
                "meizel: budget artifact unavailable: {e}; full table follows"
            ));
            stdout_lines.push(table);
            None
        }
    };
    let cov = snapshots
        .iter()
        .map(|s| format!("{}={}", s.owner, s.coverage()))
        .collect::<Vec<_>>()
        .join("; ");
    stdout_lines.push(format!("meizel: budget coverage: {cov}"));
    if !snapshots.iter().any(|s| s.owner == "memory-pool") {
        stdout_lines
            .push("meizel: memory-pool=not-provided (live-owner budgets not measured)".to_string());
    }
    for snap in &snapshots {
        for (kind, reason) in &snap.unavailable {
            stderr_lines.push(format!(
                "meizel: budget report: {kind}: measurements unavailable: {reason}"
            ));
        }
    }
    if snapshots
        .iter()
        .any(|s| s.rows.iter().any(|r| r.attention()))
    {
        stderr_lines
            .push("meizel: changed budgets with <=10% remaining (report only):".to_string());
        let att = render_snapshots(&snapshots, true);
        stderr_lines.push(att.trim_end_matches('\n').to_string());
    }
    (stdout_lines, stderr_lines, saved_md)
}

const FILE_CEILING_GUIDANCE: &str = "the file budget leaves room for cohesive logic behind a small interface; review responsibility boundaries, separate pure decisions from I/O orchestration, and use one of 3 clean refactoring shapes instead of mechanical shallow splits (*_part[0-9].py or naked *_helpers.py): (1) extract pure data contracts to contracts.py, (2) extract strict Pure Core module, (3) create a cohesive subpackage with a narrow meizel.toml exports door";
const DIRECTORY_CEILING_GUIDANCE: &str = "the entry cap bounds the concepts at one directory, not total project size; directory depth is unrestricted, so group related behavior into cohesive subpackages with narrow meizel.toml exports doors";
const BUDGET_DOC: &str =
    "docs/conventions/python-conventions.md (per-file line budget, directory budget)";
const FILE_CEILING_WHY: &str = "a file's length is how much of it one reader, one diff and one test run have to hold at once, so past the ceiling every change to this file reopens the whole of it and nobody can say what its interface leaves out — whoever crosses the line owns finding that boundary, and a split that only shortens the file leaves the same boundary in two places";
const DIRECTORY_CEILING_WHY: &str = "past the cap each addition buries another name a reader needs to find anything here, so whoever stays over it owns regrouping the behavior into a subpackage rather than adding one more sibling";
const BINARY_WINDOW: usize = 8192;

fn norm_lexical(base: &Path, raw: &str) -> PathBuf {
    let joined = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        base.join(raw)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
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

fn is_valid_posix_rel(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.ends_with('/') {
        return false;
    }
    let parts: Vec<&str> = name.split('/').collect();
    !parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
}

/// Exact port of `meizel.budgets.budget_plans.tracked_children`.
pub fn tracked_children(raw_ls_files: &[u8]) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    if !raw_ls_files.is_empty() && !raw_ls_files.ends_with(&[0]) {
        return Err("tracked Git paths are not NUL-terminated".to_string());
    }
    let mut children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if raw_ls_files.is_empty() {
        return Ok(children);
    }
    for raw in raw_ls_files[..raw_ls_files.len() - 1].split(|&b| b == 0) {
        let name =
            std::str::from_utf8(raw).map_err(|_| "non-UTF-8 tracked Git path".to_string())?;
        if !is_valid_posix_rel(name) {
            return Err(format!("invalid tracked Git path: {}", py_repr(name)));
        }
        let parts: Vec<&str> = name.split('/').collect();
        if parts.last() == Some(&MANIFEST) {
            continue;
        }
        for (depth, &child) in parts.iter().enumerate() {
            let dir = parts[..depth].join("/");
            children.entry(dir).or_default().insert(child.to_string());
        }
    }
    Ok(children)
}

fn judged_directories(
    children: &BTreeMap<String, BTreeSet<String>>,
    targets: &[PathBuf],
    repo_root: &Path,
) -> BTreeMap<String, usize> {
    let mut selected: BTreeSet<String> = BTreeSet::new();
    for target in targets {
        let Ok(rel) = target.strip_prefix(repo_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.is_empty() || rel_str == "." {
            for k in children.keys() {
                selected.insert(k.clone());
            }
            continue;
        }
        for dir in children.keys() {
            if within(dir, &rel_str) {
                selected.insert(dir.clone());
            }
        }
        let parts: Vec<&str> = rel_str.split('/').collect();
        for depth in 1..parts.len() {
            selected.insert(parts[..depth].join("/"));
        }
    }
    selected
        .into_iter()
        .filter(|d| !d.is_empty())
        .filter_map(|d| children.get(&d).map(|set| (d, set.len())))
        .collect()
}

fn path_has_ignored_component(rel: &str) -> bool {
    rel.split('/')
        .any(|p| p.starts_with('.') || p == "__pycache__" || p == "migrations")
}

fn has_symlink_ancestor(path: &Path) -> bool {
    let mut cur = path;
    loop {
        if let Ok(meta) = fs::symlink_metadata(cur)
            && meta.file_type().is_symlink()
        {
            return true;
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => return false,
        }
    }
}

fn judged_path(target: &Path, scope: &Path, repo_root: &Path) -> Option<PathBuf> {
    let selected = if target == scope || target.starts_with(scope) {
        target
    } else if scope.starts_with(target) {
        scope
    } else {
        return None;
    };
    let rel = selected.strip_prefix(repo_root).ok()?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if !rel_str.is_empty() && path_has_ignored_component(&rel_str) {
        return None;
    }
    if has_symlink_ancestor(selected) {
        return None;
    }
    Some(selected.to_path_buf())
}

fn walk_budget_py_files(selected: &[PathBuf], repo_root: &Path) -> BTreeSet<PathBuf> {
    let mut found = BTreeSet::new();
    for entry_path in selected {
        let Ok(meta) = fs::symlink_metadata(entry_path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_file() {
            if entry_path.extension().and_then(|e| e.to_str()) == Some("py")
                && let Ok(rel) = entry_path.strip_prefix(repo_root)
            {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !path_has_ignored_component(&rel_str) {
                    found.insert(entry_path.clone());
                }
            }
            continue;
        }
        if !meta.file_type().is_dir() {
            continue;
        }
        let mut stack = vec![entry_path.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for item in rd.flatten() {
                let Ok(name) = item.file_name().into_string() else {
                    continue;
                };
                if name.starts_with('.') || name == "__pycache__" {
                    continue;
                }
                let Ok(ft) = item.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if name == "migrations" && ft.is_dir() {
                    continue;
                }
                let child = item.path();
                if ft.is_dir() {
                    stack.push(child);
                } else if ft.is_file() && child.extension().and_then(|e| e.to_str()) == Some("py") {
                    found.insert(child);
                }
            }
        }
    }
    found
}

fn read_utf8_source(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    let window = &data[..data.len().min(BINARY_WINDOW)];
    if window.contains(&0) {
        return None;
    }
    String::from_utf8(data).ok()
}

/// Evaluates file-line and directory-entry budgets matching `meizel.budgets.limits.check_report`.
pub fn run_budgets_check(
    universe: &Universe,
    base: &Path,
    raw_paths: &[String],
    changed: &FxHashSet<String>,
    explicit_structure_dirs: &[String],
    as_json: bool,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let canon_root = fs::canonicalize(&universe.root).unwrap_or_else(|_| universe.root.clone());
    let structure_dirs: Vec<String> = if !explicit_structure_dirs.is_empty() {
        explicit_structure_dirs.to_vec()
    } else if universe.root.join(MANIFEST).is_file() {
        let text = fs::read_to_string(universe.root.join(MANIFEST))
            .map_err(|e| format!("{MANIFEST}: {e}"))?;
        let doc: toml::Value = toml::from_str(&text).map_err(|e| format!("{MANIFEST}: {e}"))?;
        if let Some(roles_val) = doc.get("roles") {
            let (roles, problems) = crate::roles::check_table(roles_val);
            if let Some((_, msg)) = problems.first() {
                return Err(format!("{MANIFEST}: invalid [roles]: {msg}"));
            }
            select_packages(&roles, &["application", "standalone", "tests", "tooling"])
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    let (targets, directory_targets): (Vec<PathBuf>, Vec<PathBuf>) = if raw_paths.is_empty() {
        (
            structure_dirs.iter().map(|d| canon_root.join(d)).collect(),
            vec![canon_root.clone()],
        )
    } else {
        let sel: Vec<PathBuf> = raw_paths.iter().map(|r| norm_lexical(base, r)).collect();
        (sel.clone(), sel)
    };

    let mut selected = Vec::new();
    for t in &targets {
        for d in &structure_dirs {
            let scope = canon_root.join(d);
            if let Some(chosen) = judged_path(t, &scope, &canon_root) {
                selected.push(chosen);
            }
        }
    }
    let py_files = walk_budget_py_files(&selected, &canon_root);
    let mut file_rows: Vec<(String, usize)> = py_files
        .into_par_iter()
        .filter_map(|p| {
            let text = read_utf8_source(&p)?;
            let rel = p
                .strip_prefix(&canon_root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| p.to_string_lossy().replace('\\', "/"));
            Some((rel, py_splitlines_count(&text)))
        })
        .collect();
    file_rows.sort_by(|a, b| a.0.cmp(&b.0));

    let children = tracked_children(&universe.raw_ls_files)?;
    let judged = judged_directories(&children, &directory_targets, &canon_root);

    let mut by_parts: Vec<&(String, usize)> = file_rows.iter().collect();
    by_parts.sort_by(|a, b| a.0.split('/').cmp(b.0.split('/')));

    let mut violations = Vec::new();
    for (name, count) in &by_parts {
        if *count > HARD_CEILING {
            violations.push(format!(
                "{name}:{count}: file is {count} lines, over the {HARD_CEILING}-line hard ceiling — {FILE_CEILING_GUIDANCE}; {FILE_CEILING_WHY}. See {BUDGET_DOC}."
            ));
        }
    }
    for (name, count) in &judged {
        if *count > DIRECTORY_CEILING {
            violations.push(format!(
                "{name}: directory has {count} direct entries, over the {DIRECTORY_CEILING}-entry cap — {DIRECTORY_CEILING_GUIDANCE}; {DIRECTORY_CEILING_WHY}. See {BUDGET_DOC}."
            ));
        }
    }

    let mut rows = Vec::with_capacity(file_rows.len() + judged.len());
    for (name, count) in &file_rows {
        rows.push(BudgetRow {
            kind: "python-lines".to_string(),
            location: name.clone(),
            current: *count,
            limit: HARD_CEILING,
            changed: changed.contains(name.as_str()),
            source: String::new(),
        });
    }
    for (name, count) in &judged {
        rows.push(BudgetRow {
            kind: "directory-entries".to_string(),
            location: name.clone(),
            current: *count,
            limit: DIRECTORY_CEILING,
            changed: changed.iter().any(|p| within(p, name)),
            source: String::new(),
        });
    }
    let attention: Vec<BudgetRow> = rows.into_iter().filter(|r| r.attention()).collect();
    let warnings = if attention.is_empty() {
        Vec::new()
    } else {
        vec![format!(
            "meizel: changed budgets with <=10% remaining (report only):\n{}",
            render_table(&attention)
        )]
    };

    let ok = violations.is_empty();
    let exit_code = if ok { 0 } else { 1 };
    if !as_json {
        let mut out = warnings;
        out.extend(violations);
        return Ok((exit_code, out, Vec::new()));
    }

    let mut obj = BTreeMap::new();
    obj.insert(
        "directory_ceiling".to_string(),
        PyJson::Int(DIRECTORY_CEILING as i64),
    );
    obj.insert(
        "files".to_string(),
        PyJson::Arr(
            file_rows
                .into_iter()
                .map(|(path, lines)| {
                    let mut m = BTreeMap::new();
                    m.insert("lines".to_string(), PyJson::Int(lines as i64));
                    m.insert("path".to_string(), PyJson::Str(path));
                    PyJson::Obj(m)
                })
                .collect(),
        ),
    );
    obj.insert("hard_ceiling".to_string(), PyJson::Int(HARD_CEILING as i64));
    obj.insert("ok".to_string(), PyJson::Bool(ok));
    obj.insert(
        "structure_dirs".to_string(),
        PyJson::Arr(structure_dirs.into_iter().map(PyJson::Str).collect()),
    );
    obj.insert(
        "tracked_directories".to_string(),
        PyJson::Obj(
            judged
                .into_iter()
                .map(|(k, v)| (k, PyJson::Int(v as i64)))
                .collect(),
        ),
    );
    obj.insert(
        "violations".to_string(),
        PyJson::Arr(violations.into_iter().map(PyJson::Str).collect()),
    );
    obj.insert(
        "warnings".to_string(),
        PyJson::Arr(warnings.into_iter().map(PyJson::Str).collect()),
    );
    Ok((
        exit_code,
        vec![format_pretty(&PyJson::Obj(obj))],
        Vec::new(),
    ))
}
