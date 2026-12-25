use std::collections::BTreeMap;

use rayon::prelude::*;
use rustc_hash::FxHashSet;

use crate::manifest::load_manifests;
use crate::model::{Sources, basename, first_component, within};
use crate::policy::{POLICY, load_policy};
use crate::py_json::py_json_str;
use crate::py_resolve::PythonModules;
use crate::py_scanner::{ScannerShared, scan_python_source, type_checking_message};
use crate::roles::select_packages;
use crate::scan_cache::{
    CachedPyScan, ScanCacheContext, file_sig, load_scans_raw, new_scans_entry, save_facts_out,
    save_scans, scans_snapshot_valid, sha256_bytes, sha256_file,
};
use crate::universe::Universe;

fn within_any(path: &str, targets: &[String]) -> bool {
    targets.iter().any(|t| t.is_empty() || within(path, t))
}

fn type_checking_in_scope(path: &str, packages: &[String]) -> bool {
    if path == "conftest.py" {
        return true;
    }
    path.ends_with(".py")
        && !basename(path).starts_with("test_")
        && packages.iter().any(|p| p == first_component(path))
}

pub fn hash_policy_and_manifests(universe: &Universe) -> (String, String) {
    let policy_hash = if universe.files.contains(POLICY) {
        sha256_bytes(universe.load_text(POLICY).unwrap_or_default().as_bytes())
    } else {
        sha256_bytes(b"")
    };
    let mut m_buf = Vec::new();
    for dir in &universe.manifest_dirs {
        let mpath = if dir.is_empty() {
            "meizel.toml".to_string()
        } else {
            format!("{dir}/meizel.toml")
        };
        m_buf.extend_from_slice(mpath.as_bytes());
        m_buf.push(0);
        m_buf.extend_from_slice(universe.load_text(&mpath).unwrap_or_default().as_bytes());
        m_buf.push(0);
    }
    (policy_hash, sha256_bytes(&m_buf))
}

pub fn hash_py_layout(universe: &Universe) -> String {
    let mut buf = Vec::new();
    for p in &universe.files_sorted {
        if p.ends_with(".py") || p.ends_with("/pyproject.toml") || p == "meizel.toml" {
            buf.extend_from_slice(p.as_bytes());
            buf.push(0);
        }
    }
    sha256_bytes(&buf)
}

pub fn run_facts(
    universe: &Universe,
    lang: &str,
    targets: &[String],
    as_json: bool,
    cache: &ScanCacheContext,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    if lang != "python" {
        return Err(format!(
            "unsupported facts language: {lang:?} (expected 'python')"
        ));
    }
    for target in targets {
        if !target.is_empty() && !universe.files.contains(target) && !universe.dirs.contains(target)
        {
            return Err(format!("{target}: not a tracked file or directory"));
        }
    }

    let (policy, policy_diags) = load_policy(universe);
    let (manifests, manifest_diags) = load_manifests(universe, &policy.state_kinds);
    let mut problems = manifest_diags;
    problems.extend(policy_diags);
    if !problems.is_empty() {
        return Ok((2, Vec::new(), problems.iter().map(|d| d.render()).collect()));
    }

    let root_roles = manifests.get("").map(|m| &m.roles);
    let mut packages: Vec<String> = root_roles
        .map(|r| {
            select_packages(
                r,
                &["application", "standalone", "tooling", "templates", "tests"],
            )
        })
        .unwrap_or_default();
    packages.sort();
    let mut allowed_vec: Vec<String> = policy
        .reasons("type-checking", "files")
        .into_keys()
        .collect();
    allowed_vec.sort();
    let allowed_set: FxHashSet<&str> = allowed_vec.iter().map(String::as_str).collect();

    let (policy_hash, manifests_hash) = hash_policy_and_manifests(universe);
    let layout_hash = hash_py_layout(universe);
    let all_py: Vec<String> = universe.files_ending(&[".py"]);
    let selected: Vec<String> = all_py
        .iter()
        .filter(|p| targets.is_empty() || within_any(p, targets))
        .cloned()
        .collect();

    // Reuse cached Python scans when layout/policy/exe match; re-scan only modified files.
    let mut cached_map: BTreeMap<String, CachedPyScan> = BTreeMap::new();
    let mut cached_saved_at = 0i128;
    let mut reuse_existing = false;
    if let Some(entry) = load_scans_raw(cache)
        && scans_snapshot_valid(&universe.root, &entry)
        && entry.policy_sha256 == policy_hash
        && entry.manifests_sha256 == manifests_hash
        && entry.py_layout_sha256 == layout_hash
    {
        cached_saved_at = entry.saved_at_ns;
        cached_map = entry.py_scans;
        reuse_existing = true;
    }

    let mut scans_to_use = BTreeMap::new();
    let mut to_scan = Vec::new();
    for path in &selected {
        let full = universe.root.join(path);
        let cur_sig = file_sig(&full);
        if reuse_existing
            && let (Some(hit), Some(sig)) = (cached_map.get(path), cur_sig)
            && sig == hit.sig
            && (sig.mtime_ns() < cached_saved_at - 2_000_000_000
                || sha256_file(&full).as_deref() == Some(hit.sha256.as_str()))
        {
            scans_to_use.insert(path.clone(), hit.scan.clone());
        } else {
            to_scan.push(path.clone());
        }
    }

    if !to_scan.is_empty() {
        let mods = PythonModules::build(universe)?;
        let sources = Sources::default();
        let shared = ScannerShared::from_policy(&policy);
        let scanned: Result<Vec<(String, CachedPyScan)>, String> = to_scan
            .par_iter()
            .map(|path| {
                let full = universe.root.join(path);
                let bytes =
                    std::fs::read(&full).map_err(|e| format!("{path}: cannot read: {e}"))?;
                let text =
                    std::str::from_utf8(&bytes).map_err(|e| format!("{path}: cannot read: {e}"))?;
                let sig = file_sig(&full).ok_or_else(|| format!("{path}: cannot stat"))?;
                let scan = scan_python_source(&mods, path, text, &sources, &shared)?;
                Ok((
                    path.clone(),
                    CachedPyScan {
                        sig,
                        sha256: sha256_bytes(&bytes),
                        scan,
                    },
                ))
            })
            .collect();
        for (path, entry) in scanned? {
            scans_to_use.insert(path.clone(), entry.scan.clone());
            cached_map.insert(path, entry);
        }
        if cache.enabled && targets.is_empty() {
            let dirs: Vec<String> = universe.dirs.iter().cloned().collect();
            if let Some(new_entry) = new_scans_entry(
                &universe.root,
                &dirs,
                &universe.files_sorted,
                crate::scan_cache::ScansPayload {
                    policy_sha256: policy_hash,
                    manifests_sha256: manifests_hash,
                    py_layout_sha256: layout_hash,
                    py_scans: cached_map,
                },
            ) {
                save_scans(cache, &new_entry);
            }
        }
    }

    type FactRow<'a> = (&'a str, usize, &'a str, &'a str, &'a [String], &'a str);
    let mut fact_rows: Vec<FactRow<'_>> = Vec::new();
    let mut tc_rows: Vec<(&str, usize, &str, bool)> = Vec::new();
    let tc_msg = type_checking_message();
    for path in &selected {
        let scan = &scans_to_use[path];
        for f in &scan.facts {
            fact_rows.push((
                f.src.as_str(),
                f.line,
                f.kind.as_str(),
                f.dst.as_str(),
                f.names.as_slice(),
                f.detail.as_str(),
            ));
        }
        if type_checking_in_scope(path, &packages)
            && let Some(ref py) = scan.python
        {
            let allowed = allowed_set.contains(path.as_str());
            for &line in &py.type_checking {
                tc_rows.push((path.as_str(), line, tc_msg, allowed));
            }
        }
    }
    fact_rows.sort();
    tc_rows.sort();

    if !as_json {
        let lines = fact_rows
            .iter()
            .map(|(src, line, kind, dst, _, _)| format!("{src}:{line}: [{kind}] {dst}"))
            .collect();
        return Ok((0, lines, Vec::new()));
    }

    // Stream directly into one pre-sized buffer to match Python `json.dumps(indent=2, sort_keys=True)`
    // without allocating a giant intermediate DOM tree.
    let mut out = String::with_capacity(fact_rows.len() * 192 + selected.len() * 32 + 256);
    out.push_str("{\n  \"facts\": ");
    if fact_rows.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, (src, line, kind, dst, names, detail)) in fact_rows.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"detail\": ");
            out.push_str(&py_json_str(detail));
            out.push_str(",\n      \"dst\": ");
            out.push_str(&py_json_str(dst));
            out.push_str(",\n      \"kind\": ");
            out.push_str(&py_json_str(kind));
            out.push_str(",\n      \"line\": ");
            use std::fmt::Write as _;
            let _ = write!(out, "{line}");
            out.push_str(",\n      \"names\": ");
            write_str_array(&mut out, names.iter().map(String::as_str), "      ");
            out.push_str(",\n      \"src\": ");
            out.push_str(&py_json_str(src));
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str(",\n  \"files\": ");
    write_str_array(&mut out, selected.iter().map(String::as_str), "  ");
    out.push_str(",\n  \"lang\": ");
    out.push_str(&py_json_str(lang));
    out.push_str(",\n  \"type_checking\": ");
    if tc_rows.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (i, (path, line, message, allowed)) in tc_rows.iter().enumerate() {
            if i > 0 {
                out.push_str(",\n");
            }
            out.push_str("    {\n      \"allowed\": ");
            out.push_str(if *allowed { "true" } else { "false" });
            out.push_str(",\n      \"line\": ");
            use std::fmt::Write as _;
            let _ = write!(out, "{line}");
            out.push_str(",\n      \"message\": ");
            out.push_str(&py_json_str(message));
            out.push_str(",\n      \"path\": ");
            out.push_str(&py_json_str(path));
            out.push_str("\n    }");
        }
        out.push_str("\n  ]");
    }
    out.push_str(",\n  \"type_checking_allowed\": ");
    write_str_array(&mut out, allowed_vec.iter().map(String::as_str), "  ");
    out.push_str(",\n  \"type_checking_packages\": ");
    write_str_array(&mut out, packages.iter().map(String::as_str), "  ");
    out.push_str("\n}");

    if cache.enabled && targets.is_empty() {
        let dirs: Vec<String> = universe.dirs.iter().cloned().collect();
        save_facts_out(
            cache,
            &universe.root,
            &dirs,
            &universe.files_sorted,
            out.clone(),
        );
    }
    Ok((0, vec![out], Vec::new()))
}

fn write_str_array<'a>(out: &mut String, items: impl Iterator<Item = &'a str>, indent: &str) {
    let mut iter = items.peekable();
    if iter.peek().is_none() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let mut first = true;
    for s in iter {
        if !first {
            out.push_str(",\n");
        }
        first = false;
        out.push_str(indent);
        out.push_str("  ");
        out.push_str(&py_json_str(s));
    }
    out.push('\n');
    out.push_str(indent);
    out.push(']');
}
