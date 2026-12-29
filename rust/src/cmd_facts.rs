use std::collections::BTreeMap;

use rayon::prelude::*;
use rustc_hash::FxHashSet;

use crate::manifest::load_manifests;
use crate::model::{Sources, basename, first_component, within};
use crate::policy::{POLICY, load_policy};
use crate::py_json::py_json_str;
use crate::py_resolve::PythonModules;
use crate::py_scanner::{ScannerShared, scan_python_source_with_deps, type_checking_message};
use crate::roles::source_packages;
use crate::scan_cache::{
    CachedPyScan, RACY_WINDOW_NS, SHARD_COUNT, ScanCacheContext, ScansIndexPayload, ScansShard,
    file_sig, load_scans, new_scans_index, now_ns, save_facts_out, save_scans_index,
    save_scans_shard, sha256_bytes, sha256_file, shard_of,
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
        let name = basename(p);
        if p.ends_with(".py")
            || p.ends_with("/pyproject.toml")
            || p == "meizel.toml"
            || (name.starts_with("requirements") && name.ends_with(".txt"))
        {
            buf.extend_from_slice(p.as_bytes());
            buf.push(0);
            if p.ends_with("/pyproject.toml") {
                buf.extend_from_slice(universe.load_text(p).unwrap_or_default().as_bytes());
                buf.push(0);
            }
        }
    }
    sha256_bytes(&buf)
}

pub fn hash_ts_layout(universe: &Universe) -> String {
    let mut buf = Vec::new();
    for p in &universe.files_sorted {
        buf.extend_from_slice(p.as_bytes());
        buf.push(0);
        // A referenced or extended config can use any JSON filename.
        if p.ends_with(".json") || p.ends_with(".jsonc") {
            buf.extend_from_slice(universe.load_text(p).unwrap_or_default().as_bytes());
            buf.push(0);
        }
    }
    sha256_bytes(&buf)
}

pub fn hash_sources(sources: &Sources) -> String {
    let mut names: Vec<(&str, &str)> = sources
        .names
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    names.sort_unstable();
    let mut calls: Vec<(&str, &str)> = sources
        .calls
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    calls.sort_unstable();
    let mut uses: Vec<&str> = sources.uses.iter().map(String::as_str).collect();
    uses.sort_unstable();
    let mut unless: Vec<(&str, &str, Option<usize>)> = sources
        .unless
        .iter()
        .map(|(k, v)| (k.as_str(), v.parameter.as_str(), v.position))
        .collect();
    unless.sort_unstable();
    let mut buf = Vec::new();
    for (k, v) in names {
        buf.extend_from_slice(b"N");
        buf.extend_from_slice(k.as_bytes());
        buf.push(0);
        buf.extend_from_slice(v.as_bytes());
        buf.push(0);
    }
    for (k, v) in calls {
        buf.extend_from_slice(b"C");
        buf.extend_from_slice(k.as_bytes());
        buf.push(0);
        buf.extend_from_slice(v.as_bytes());
        buf.push(0);
    }
    for u in uses {
        buf.extend_from_slice(b"U");
        buf.extend_from_slice(u.as_bytes());
        buf.push(0);
    }
    for (k, param, pos) in unless {
        buf.extend_from_slice(b"L");
        buf.extend_from_slice(k.as_bytes());
        buf.push(0);
        buf.extend_from_slice(param.as_bytes());
        buf.push(0);
        match pos {
            Some(p) => buf.extend_from_slice(p.to_string().as_bytes()),
            None => buf.push(b'-'),
        }
        buf.push(0);
    }
    sha256_bytes(&buf)
}

pub fn run_facts(
    universe: &Universe,
    lang: &str,
    targets: &[String],
    as_json: bool,
    include_untracked: bool,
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
            let label = if include_untracked {
                "file or directory"
            } else {
                "tracked file or directory"
            };
            return Err(format!("{target}: not a {label}"));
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
            source_packages(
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

    let use_cache = cache.enabled && !include_untracked;
    let saved_at_ns = now_ns();
    // Reuse cached Python scans when layout/policy/exe match; re-scan only modified files
    // and any files whose cross-file module_bindings dependencies changed.
    let mut cached_map: BTreeMap<String, CachedPyScan> = BTreeMap::new();
    let mut cached_saved_at = 0i128;
    let mut reuse_existing = false;
    let mut prev_has_sources = false;
    let mut missing_shards = [false; SHARD_COUNT];
    if use_cache
        && let Some(loaded) = load_scans(cache)
        && loaded.index.policy_sha256 == policy_hash
        && loaded.index.manifests_sha256 == manifests_hash
        && loaded.index.py_layout_sha256 == layout_hash
    {
        cached_saved_at = loaded.index.saved_at_ns;
        prev_has_sources = !loaded.index.sources_sha256.is_empty();
        for (idx, shard_opt) in loaded.shards.into_iter().enumerate() {
            match shard_opt {
                Some(shard) => cached_map.extend(shard.py),
                None => missing_shards[idx] = true,
            }
        }
        reuse_existing = true;
    }

    let mut scans_to_use = BTreeMap::new();
    let mut dirty_shards = if reuse_existing {
        missing_shards
    } else {
        [true; SHARD_COUNT]
    };
    let (to_scan, cached_hits) = select_py_scans(
        universe,
        &all_py,
        &selected,
        reuse_existing,
        cached_saved_at,
        &mut cached_map,
        &mut dirty_shards,
    );
    for (path, scan) in cached_hits {
        scans_to_use.insert(path, scan);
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
                let (scan, deps) =
                    scan_python_source_with_deps(&mods, path, text, &sources, &shared)?;
                Ok((
                    path.clone(),
                    CachedPyScan {
                        sig,
                        sha256: sha256_bytes(&bytes),
                        deps,
                        scan,
                    },
                ))
            })
            .collect();
        for (path, entry) in scanned? {
            dirty_shards[shard_of(&path)] = true;
            scans_to_use.insert(path.clone(), entry.scan.clone());
            cached_map.insert(path, entry);
        }
        // Preserve check's richer scans-v2 cache (with full ambient sources and TS scans)
        // so running `facts` after an edit does not force the next `check` to cold-scan.
        if use_cache
            && targets.is_empty()
            && !prev_has_sources
            && let Some(new_index) = new_scans_index(ScansIndexPayload {
                saved_at_ns,
                policy_sha256: policy_hash,
                manifests_sha256: manifests_hash,
                py_layout_sha256: layout_hash,
                sources_sha256: String::new(),
                ts_layout_sha256: String::new(),
            })
        {
            let mut buckets: Vec<ScansShard> =
                (0..SHARD_COUNT).map(|_| ScansShard::default()).collect();
            for (path, entry) in cached_map {
                let idx = shard_of(&path);
                if dirty_shards[idx] {
                    buckets[idx].py.insert(path, entry);
                }
            }
            (0..SHARD_COUNT).into_par_iter().for_each(|idx| {
                if dirty_shards[idx] {
                    save_scans_shard(cache, idx, &buckets[idx]);
                }
            });
            save_scans_index(cache, &new_index);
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

    if use_cache && targets.is_empty() {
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

fn select_py_scans(
    universe: &Universe,
    all_py: &[String],
    selected: &[String],
    reuse_existing: bool,
    cached_saved_at: i128,
    cached_map: &mut BTreeMap<String, CachedPyScan>,
    dirty_shards: &mut [bool; SHARD_COUNT],
) -> (Vec<String>, Vec<(String, crate::model::FileScan)>) {
    let mut dirty_py: FxHashSet<String> = FxHashSet::default();
    if reuse_existing {
        let all_py_set: FxHashSet<&str> = all_py.iter().map(String::as_str).collect();
        let removed: Vec<String> = cached_map
            .keys()
            .filter(|old| !all_py_set.contains(old.as_str()))
            .cloned()
            .collect();
        for old in removed {
            dirty_shards[shard_of(&old)] = true;
            cached_map.remove(&old);
            dirty_py.insert(old);
        }
    }
    let mut checked_clean: FxHashSet<String> = FxHashSet::default();
    let is_entry_clean = |path: &str, saved_at: i128| -> bool {
        let Some(hit) = cached_map.get(path) else {
            return false;
        };
        let full = universe.root.join(path);
        let Some(sig) = file_sig(&full) else {
            return false;
        };
        sig == hit.sig
            && (sig.mtime_ns() < saved_at - RACY_WINDOW_NS
                || (!hit.sha256.is_empty()
                    && sha256_file(&full).as_deref() == Some(hit.sha256.as_str())))
    };
    for path in selected {
        if reuse_existing && is_entry_clean(path, cached_saved_at) {
            checked_clean.insert(path.clone());
        } else {
            dirty_py.insert(path.clone());
        }
    }
    let mut to_scan = Vec::new();
    let mut hits = Vec::new();
    for path in selected {
        if dirty_py.contains(path) {
            to_scan.push(path.clone());
            continue;
        }
        let dep_dirty = {
            let deps = cached_map[path].deps.clone();
            let mut found_dirty = false;
            for dep in deps {
                if dirty_py.contains(&dep) {
                    found_dirty = true;
                    break;
                }
                if checked_clean.contains(&dep) {
                    continue;
                }
                if is_entry_clean(&dep, cached_saved_at) {
                    checked_clean.insert(dep);
                } else {
                    dirty_py.insert(dep);
                    found_dirty = true;
                    break;
                }
            }
            found_dirty
        };
        if dep_dirty {
            to_scan.push(path.clone());
        } else {
            hits.push((path.clone(), cached_map[path].scan.clone()));
        }
    }
    (to_scan, hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FileScan, Language};

    #[test]
    fn explicit_target_invalidates_when_cross_file_dep_changes() {
        let dir =
            std::env::temp_dir().join(format!("meizel-facts-dep-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("pkg")).unwrap();
        let a_path = dir.join("pkg/a.py");
        let b_path = dir.join("pkg/b.py");
        std::fs::write(&a_path, "from pkg import b\n").unwrap();
        std::fs::write(&b_path, "VALUE = 1\n").unwrap();

        let all_py = vec!["pkg/a.py".to_string(), "pkg/b.py".to_string()];
        let universe = Universe::from_parts(dir.clone(), Vec::new(), all_py.clone());
        let saved_at = now_ns();
        let mut cached_map = BTreeMap::from([
            (
                "pkg/a.py".to_string(),
                CachedPyScan {
                    sig: file_sig(&a_path).unwrap(),
                    sha256: sha256_file(&a_path).unwrap(),
                    deps: vec!["pkg/b.py".to_string()],
                    scan: FileScan::empty("pkg/a.py".to_string(), Language::Python),
                },
            ),
            (
                "pkg/b.py".to_string(),
                CachedPyScan {
                    sig: file_sig(&b_path).unwrap(),
                    sha256: sha256_file(&b_path).unwrap(),
                    deps: Vec::new(),
                    scan: FileScan::empty("pkg/b.py".to_string(), Language::Python),
                },
            ),
        ]);

        let selected = vec!["pkg/a.py".to_string()];
        let mut dirty_shards = [false; SHARD_COUNT];
        let (to_scan, hits) = select_py_scans(
            &universe,
            &all_py,
            &selected,
            true,
            saved_at,
            &mut cached_map,
            &mut dirty_shards,
        );
        assert!(to_scan.is_empty());
        assert_eq!(hits.len(), 1);

        // Same-length modification of dependency pkg/b.py without touching pkg/a.py.
        std::fs::write(&b_path, "VALUE = 2\n").unwrap();
        let (to_scan_after, hits_after) = select_py_scans(
            &universe,
            &all_py,
            &selected,
            true,
            saved_at,
            &mut cached_map,
            &mut dirty_shards,
        );
        assert_eq!(to_scan_after, vec!["pkg/a.py".to_string()]);
        assert!(hits_after.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
