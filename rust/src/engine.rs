use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

use crate::budgets;
use crate::comments;
use crate::ledger;
use crate::manifest::load_manifests;
use crate::model::{
    DYNAMIC_ATTR_FORMS, Diagnostic, EXTERNAL_FORMS, Fact, FileScan, Language, SOURCE_EXTENSIONS,
    within,
};
use crate::policy::{check_policy, load_policy};
use crate::py_judge::{python_facts, python_rules, python_sources, stale_readers};
use crate::py_resolve::PythonModules;
use crate::py_scanner::{ScannerShared, scan_python_source, scan_python_source_with_deps};
use crate::roles::check_roles;
use crate::rule::{
    ambient_diagnostics, any_collaborator_diagnostics, approval_problems, declared_sites,
    inert_roots, judge_facts, paid_ratchet, patch_diagnostics, purity_diagnostics,
    source_diagnostics, stale_approvals, stale_diagnostics, stale_edges, stale_exports,
    stale_roots, stale_sites, type_cast_diagnostics,
};
use crate::scan_cache::{
    CachedPyScan, CachedTsScan, FileSig, RACY_WINDOW_NS, SHARD_COUNT, ScanCacheContext,
    ScansIndexPayload, ScansShard, file_sig, load_scans, new_scans_index, now_ns, save_scans_index,
    save_scans_shard, sha256_bytes, shard_of,
};
use crate::ts_config::{load_ts_config, typescript_files};
use crate::ts_scanner::{
    extract_ts_enums, scan_typescript_files, scan_typescript_subset_from_texts,
};
use crate::universe::Universe;

#[derive(Serialize)]
pub struct ParityDump {
    pub python_files: usize,
    pub typescript_files: usize,
    pub fact_count: usize,
    pub manifest_count: usize,
    pub verdict_count: usize,
    pub debt_total: usize,
    pub debt_dirs: usize,
    pub injected_sites: usize,
    pub coverage_line: String,
    pub ok_line: String,
    pub diagnostics: Vec<ParityDiag>,
    pub facts_by_kind: BTreeMap<String, usize>,
    pub facts_digest_sample: Vec<String>,
}

#[derive(Serialize)]
pub struct ParityDiag {
    pub path: String,
    pub line: usize,
    pub code: String,
    pub message: String,
}

pub struct CheckOutcome {
    pub exit_code: i32,
    pub stdout: Vec<String>,
    pub stderr: Vec<String>,
    pub budget_markdown: Option<String>,
    pub parity: Option<ParityDump>,
    pub facts_full: Option<Vec<(String, usize, String, String)>>,
}

fn within_any(path: &str, targets: &[String]) -> bool {
    targets.iter().any(|t| t.is_empty() || within(path, t))
}

fn reports_manifest(manifest_path: &str, targets: &[String], dirs: &FxHashSet<String>) -> bool {
    if targets.is_empty() || within_any(manifest_path, targets) {
        return true;
    }
    let held = crate::model::parent_of(manifest_path);
    targets
        .iter()
        .any(|t| !t.is_empty() && !dirs.contains(t.as_str()) && crate::model::parent_of(t) == held)
}

fn distinct_diagnostics(diags: Vec<Diagnostic>) -> Vec<Diagnostic> {
    let mut seen: FxHashMap<(String, usize, String, String), Diagnostic> = FxHashMap::default();
    for d in diags {
        seen.insert(
            (
                d.path.clone(),
                d.line,
                d.code.as_str().to_string(),
                d.message.clone(),
            ),
            d,
        );
    }
    seen.into_values().collect()
}

pub struct Analysis {
    #[allow(dead_code)]
    pub policy: crate::policy::Policy,
    pub enabled: Vec<String>,
    pub manifests: BTreeMap<String, crate::manifest::Manifest>,
    pub py_texts: FxHashMap<String, String>,
    pub scans: BTreeMap<String, FileScan>,
    pub facts: Vec<Fact>,
    pub needed: crate::rule::NeededMap,
    pub projections: Vec<crate::rule::Projection>,
    pub diagnostics: Vec<Diagnostic>,
    #[allow(dead_code)]
    pub purity_diags: Vec<Diagnostic>,
    pub verdict: Vec<Diagnostic>,
    pub inert: Vec<(String, String)>,
}

pub fn analyze(universe: &Universe, only: Option<&FxHashSet<String>>) -> Result<Analysis, String> {
    analyze_with_cache(universe, only, None, None).map(|(analysis, _, _)| analysis)
}

type PyShards = Vec<Option<BTreeMap<String, CachedPyScan>>>;
type TsShards = Vec<Option<BTreeMap<String, CachedTsScan>>>;
type PyShardOut = (String, PyShards, [bool; SHARD_COUNT]);
type TsShardOut = (TsShards, [bool; SHARD_COUNT]);
type LoadedTsEntry = (String, FileSig, String, String, Vec<String>);

fn scan_python_sharded(
    universe: &Universe,
    mods: &PythonModules<'_>,
    py_texts: &FxHashMap<String, String>,
    sources: &crate::model::Sources,
    shared: &ScannerShared,
    eligible_saved_at: Option<i128>,
    mut shards: PyShards,
) -> Result<PyShardOut, String> {
    let sources_hash = crate::cmd_facts::hash_sources(sources);
    let selected_py = &mods.python_files;
    if let Some(prev_saved_at) = eligible_saved_at {
        let all_py_set: FxHashSet<&str> = selected_py.iter().map(String::as_str).collect();
        let mut dirty_py: FxHashSet<String> = FxHashSet::default();
        let mut dirty_shards = [false; SHARD_COUNT];
        for (idx, shard_opt) in shards.iter_mut().enumerate() {
            match shard_opt {
                None => {
                    dirty_shards[idx] = true;
                }
                Some(map) => {
                    let removed: Vec<String> = map
                        .keys()
                        .filter(|p| !all_py_set.contains(p.as_str()))
                        .cloned()
                        .collect();
                    for old in removed {
                        map.remove(&old);
                        dirty_py.insert(old);
                        dirty_shards[idx] = true;
                    }
                }
            }
        }
        let checks: Vec<(String, Option<FileSig>, bool, bool)> = selected_py
            .par_iter()
            .map(|path| {
                let full = universe.root.join(path);
                let cur_sig = file_sig(&full);
                let Some(map) = shards[shard_of(path)].as_ref() else {
                    return (path.clone(), cur_sig, false, false);
                };
                let Some(hit) = map.get(path) else {
                    return (path.clone(), cur_sig, false, false);
                };
                let Some(sig) = cur_sig else {
                    return (path.clone(), None, false, false);
                };
                if sig == hit.sig && sig.mtime_ns() < prev_saved_at - RACY_WINDOW_NS {
                    return (path.clone(), Some(sig), true, false);
                }
                if !hit.sha256.is_empty()
                    && let Some(text) = py_texts.get(path.as_str())
                    && sha256_bytes(text.as_bytes()) == hit.sha256
                {
                    return (path.clone(), Some(sig), true, sig != hit.sig);
                }
                (path.clone(), Some(sig), false, false)
            })
            .collect();
        let mut cur_sigs: FxHashMap<String, Option<FileSig>> = FxHashMap::default();
        for (path, sig, clean, moved_sig) in checks {
            cur_sigs.insert(path.clone(), sig);
            if !clean {
                dirty_py.insert(path);
            } else if moved_sig {
                let idx = shard_of(&path);
                if let Some(Some(entry)) = shards[idx].as_mut().map(|m| m.get_mut(&path))
                    && let Some(s) = sig
                {
                    entry.sig = s;
                    dirty_shards[idx] = true;
                }
            }
        }
        let mut to_scan = Vec::new();
        for path in selected_py {
            if dirty_py.contains(path) {
                to_scan.push(path.clone());
                continue;
            }
            if let Some(hit) = shards[shard_of(path)].as_ref().and_then(|m| m.get(path))
                && hit.deps.iter().any(|d| dirty_py.contains(d))
            {
                to_scan.push(path.clone());
            }
        }
        let scanned: Vec<Result<(String, CachedPyScan), String>> = to_scan
            .par_iter()
            .map(|path| {
                let text = py_texts
                    .get(path.as_str())
                    .ok_or_else(|| format!("{path}: cannot read"))?;
                let sig = cur_sigs
                    .get(path)
                    .copied()
                    .flatten()
                    .or_else(|| file_sig(&universe.root.join(path)))
                    .ok_or_else(|| format!("{path}: cannot stat"))?;
                let (scan, deps) = scan_python_source_with_deps(mods, path, text, sources, shared)?;
                Ok((
                    path.clone(),
                    CachedPyScan {
                        sig,
                        sha256: sha256_bytes(text.as_bytes()),
                        deps,
                        scan,
                    },
                ))
            })
            .collect();
        for r in scanned {
            let (path, entry) = r?;
            let idx = shard_of(&path);
            shards[idx]
                .get_or_insert_with(BTreeMap::new)
                .insert(path, entry);
            dirty_shards[idx] = true;
        }
        return Ok((sources_hash, shards, dirty_shards));
    }

    let scanned: Vec<Result<(String, CachedPyScan), String>> = selected_py
        .par_iter()
        .map(|path| {
            let text = py_texts
                .get(path.as_str())
                .ok_or_else(|| format!("{path}: cannot read"))?;
            let sig = file_sig(&universe.root.join(path))
                .ok_or_else(|| format!("{path}: cannot stat"))?;
            let (scan, deps) = scan_python_source_with_deps(mods, path, text, sources, shared)?;
            Ok((
                path.clone(),
                CachedPyScan {
                    sig,
                    sha256: sha256_bytes(text.as_bytes()),
                    deps,
                    scan,
                },
            ))
        })
        .collect();
    let mut next_shards: PyShards = (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect();
    for r in scanned {
        let (path, entry) = r?;
        next_shards[shard_of(&path)]
            .as_mut()
            .unwrap()
            .insert(path, entry);
    }
    Ok((sources_hash, next_shards, [true; SHARD_COUNT]))
}

fn scan_typescript_sharded(
    universe: &Universe,
    selected_ts: &[String],
    ts_cfg: &crate::ts_config::TsConfig,
    eligible_saved_at: Option<i128>,
    mut shards: TsShards,
) -> Result<TsShardOut, String> {
    if selected_ts.is_empty() {
        let mut dirty = [false; SHARD_COUNT];
        for (i, s) in shards.iter().enumerate() {
            if s.as_ref().is_some_and(|m| !m.is_empty()) {
                dirty[i] = true;
            }
        }
        return Ok((
            (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect(),
            dirty,
        ));
    }
    let all_shards_present = shards.iter().all(Option::is_some);
    if let Some(prev_saved_at) = eligible_saved_at.filter(|_| all_shards_present) {
        enum TsFileCheck {
            CleanStat(String, FileSig),
            CleanHash(String, FileSig),
            Dirty(String, FileSig, String, String, Vec<String>),
        }
        let all_ts_set: FxHashSet<&str> = selected_ts.iter().map(String::as_str).collect();
        let mut dirty_shards = [false; SHARD_COUNT];
        let mut old_enums: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (idx, map) in shards.iter_mut().filter_map(Option::as_mut).enumerate() {
            for (p, hit) in map.iter() {
                if !hit.enums.is_empty() {
                    old_enums.insert(p.clone(), hit.enums.clone());
                }
            }
            let removed: Vec<String> = map
                .keys()
                .filter(|p| !all_ts_set.contains(p.as_str()))
                .cloned()
                .collect();
            for old in removed {
                map.remove(&old);
                dirty_shards[idx] = true;
            }
        }
        let checks: Result<Vec<TsFileCheck>, String> = selected_ts
            .par_iter()
            .map(|path| {
                let full = universe.root.join(path);
                let sig = file_sig(&full).ok_or_else(|| format!("{path}: cannot stat"))?;
                if let Some(hit) = shards[shard_of(path)].as_ref().and_then(|m| m.get(path))
                    && sig == hit.sig
                    && sig.mtime_ns() < prev_saved_at - RACY_WINDOW_NS
                {
                    return Ok(TsFileCheck::CleanStat(path.clone(), sig));
                }
                let text = universe
                    .load_text(path)
                    .map_err(|e| format!("{path}: cannot read: {e}"))?;
                let sha = sha256_bytes(text.as_bytes());
                if let Some(hit) = shards[shard_of(path)].as_ref().and_then(|m| m.get(path))
                    && !hit.sha256.is_empty()
                    && sha == hit.sha256
                {
                    return Ok(TsFileCheck::CleanHash(path.clone(), sig));
                }
                let enums = extract_ts_enums(path, &text);
                Ok(TsFileCheck::Dirty(path.clone(), sig, sha, text, enums))
            })
            .collect();
        let checks = checks?;

        let mut new_enums: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut dirty_items: Vec<LoadedTsEntry> = Vec::new();
        let mut clean_paths: Vec<String> = Vec::new();
        for item in checks {
            match item {
                TsFileCheck::CleanStat(p, sig) => {
                    let idx = shard_of(&p);
                    let entry = shards[idx].as_mut().unwrap().get_mut(&p).unwrap();
                    entry.sig = sig;
                    if !entry.enums.is_empty() {
                        new_enums.insert(p.clone(), entry.enums.clone());
                    }
                    clean_paths.push(p);
                }
                TsFileCheck::CleanHash(p, sig) => {
                    let idx = shard_of(&p);
                    let entry = shards[idx].as_mut().unwrap().get_mut(&p).unwrap();
                    if entry.sig != sig {
                        dirty_shards[idx] = true;
                    }
                    entry.sig = sig;
                    if !entry.enums.is_empty() {
                        new_enums.insert(p.clone(), entry.enums.clone());
                    }
                    clean_paths.push(p);
                }
                TsFileCheck::Dirty(p, sig, sha, text, enums) => {
                    if !enums.is_empty() {
                        new_enums.insert(p.clone(), enums.clone());
                    }
                    dirty_items.push((p, sig, sha, text, enums));
                }
            }
        }
        let enum_defs: FxHashMap<String, FxHashSet<String>> = new_enums
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect();
        if new_enums != old_enums {
            let mut all_loaded: Vec<(String, String)> = Vec::with_capacity(selected_ts.len());
            let mut meta_by_path: FxHashMap<String, (FileSig, String, Vec<String>)> =
                FxHashMap::default();
            for (p, sig, sha, text, enums) in dirty_items {
                meta_by_path.insert(p.clone(), (sig, sha, enums));
                all_loaded.push((p, text));
            }
            let clean_loaded: Result<Vec<(String, String)>, String> = clean_paths
                .par_iter()
                .map(|p| {
                    let text = universe
                        .load_text(p)
                        .map_err(|e| format!("{p}: cannot read: {e}"))?;
                    Ok((p.clone(), text))
                })
                .collect();
            for (p, text) in clean_loaded? {
                let entry = shards[shard_of(&p)].as_ref().unwrap().get(&p).unwrap();
                meta_by_path.insert(
                    p.clone(),
                    (entry.sig, entry.sha256.clone(), entry.enums.clone()),
                );
                all_loaded.push((p, text));
            }
            let rescanned =
                scan_typescript_subset_from_texts(universe, &all_loaded, ts_cfg, &enum_defs);
            let mut next_shards: TsShards =
                (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect();
            for (p, scan) in rescanned {
                let (sig, sha256, enums) = meta_by_path.remove(&p).unwrap();
                next_shards[shard_of(&p)].as_mut().unwrap().insert(
                    p,
                    CachedTsScan {
                        sig,
                        sha256,
                        enums,
                        scan,
                    },
                );
            }
            return Ok((next_shards, [true; SHARD_COUNT]));
        }

        let dirty_loaded: Vec<(String, String)> = dirty_items
            .iter()
            .map(|(p, _, _, text, _)| (p.clone(), text.clone()))
            .collect();
        let mut rescanned =
            scan_typescript_subset_from_texts(universe, &dirty_loaded, ts_cfg, &enum_defs);
        for (p, sig, sha256, _, enums) in dirty_items {
            let scan = rescanned.remove(&p).unwrap();
            let idx = shard_of(&p);
            shards[idx].as_mut().unwrap().insert(
                p,
                CachedTsScan {
                    sig,
                    sha256,
                    enums,
                    scan,
                },
            );
            dirty_shards[idx] = true;
        }
        return Ok((shards, dirty_shards));
    }

    let loaded: Result<Vec<LoadedTsEntry>, String> = selected_ts
        .par_iter()
        .map(|path| {
            let full = universe.root.join(path);
            let sig = file_sig(&full).ok_or_else(|| format!("{path}: cannot stat"))?;
            let text = universe
                .load_text(path)
                .map_err(|e| format!("{path}: cannot read: {e}"))?;
            let sha = sha256_bytes(text.as_bytes());
            let enums = extract_ts_enums(path, &text);
            Ok((path.clone(), sig, sha, text, enums))
        })
        .collect();
    let loaded = loaded?;
    let enum_defs: FxHashMap<String, FxHashSet<String>> = loaded
        .iter()
        .filter(|(_, _, _, _, e)| !e.is_empty())
        .map(|(p, _, _, _, e)| (p.clone(), e.iter().cloned().collect()))
        .collect();
    let pairs: Vec<(String, String)> = loaded
        .iter()
        .map(|(p, _, _, text, _)| (p.clone(), text.clone()))
        .collect();
    let mut scanned = scan_typescript_subset_from_texts(universe, &pairs, ts_cfg, &enum_defs);
    let mut next_shards: TsShards = (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect();
    for (p, sig, sha256, _, enums) in loaded {
        let scan = scanned.remove(&p).unwrap();
        next_shards[shard_of(&p)].as_mut().unwrap().insert(
            p,
            CachedTsScan {
                sig,
                sha256,
                enums,
                scan,
            },
        );
    }
    Ok((next_shards, [true; SHARD_COUNT]))
}

type BudgetEmitOut = (Vec<String>, Vec<String>, Option<String>);
type ScanPhaseOut = (BTreeMap<String, FileScan>, Vec<Diagnostic>, bool);

#[allow(clippy::too_many_lines)]
fn analyze_with_cache(
    universe: &Universe,
    only: Option<&FxHashSet<String>>,
    cache: Option<&ScanCacheContext>,
    budget_inputs: Option<&[String]>,
) -> Result<(Analysis, bool, Option<BudgetEmitOut>), String> {
    let (policy, policy_diags) = load_policy(universe);
    let enabled = policy.enabled_languages()?;
    let (manifests, mut diagnostics) = load_manifests(universe, &policy.state_kinds);
    diagnostics.extend(policy_diags);
    diagnostics.extend(check_policy(&manifests, &policy));
    diagnostics.extend(approval_problems(&policy));
    diagnostics.extend(ledger::legal_read_recorded(&manifests));
    // reader_problems
    let reader_kinds = policy.reader_kinds();
    let mut seen_readers = FxHashSet::default();
    for kind in &reader_kinds {
        for name in policy.reasons("ambient-readers", kind).keys() {
            let trimmed = name.strip_suffix("()").unwrap_or(name);
            let msg = if !trimmed.contains('.') {
                Some(format!(
                    "[ambient-readers.{kind}] {} must be qualified, as in `pkg.module.name()` or `pkg.module.NAME`",
                    crate::model::py_repr(name)
                ))
            } else if !seen_readers.insert(name.clone()) {
                Some(format!(
                    "[ambient-readers.{kind}] {} is listed under more than one kind: a reader has one kind",
                    crate::model::py_repr(name)
                ))
            } else {
                None
            };
            if let Some(m) = msg {
                diagnostics.push(Diagnostic::plain(
                    crate::policy::POLICY,
                    policy.line_of(name, None),
                    crate::model::Code::PolicySyntax,
                    m,
                ));
            }
        }
        for name in policy.unless_for("ambient-readers", kind).keys() {
            if !name.ends_with("()") {
                diagnostics.push(Diagnostic::plain(
                    crate::policy::POLICY,
                    policy.line_of(name, None),
                    crate::model::Code::PolicySyntax,
                    format!(
                        "[ambient-readers.{kind}] {} is not a call: `unless` spares the read a call makes, so list it as `{name}()` or drop the clause",
                        crate::model::py_repr(name)
                    ),
                ));
            }
        }
    }

    let root_roles = manifests.get("").map(|m| &m.roles);
    let empty_roles = BTreeMap::new();

    let py_enabled = enabled.iter().any(|e| e == "python");
    let ts_enabled = enabled.iter().any(|e| e == "typescript");
    let py_modules = if py_enabled {
        Some(PythonModules::build(universe)?)
    } else {
        None
    };

    let cache_enabled = only.is_none() && cache.is_some_and(|c| c.enabled);
    let saved_at_ns = if cache_enabled { now_ns() } else { 0 };
    let ts_cfg_opt = if ts_enabled {
        Some(load_ts_config(&policy)?)
    } else {
        None
    };

    // Load sharded scan cache in parallel with Python file reads and layout hashes.
    let (prev_loaded, (py_texts, (policy_hash, manifests_hash, py_layout_hash, ts_layout_hash))) =
        rayon::join(
            || {
                if cache_enabled {
                    cache.and_then(load_scans)
                } else {
                    None
                }
            },
            || {
                rayon::join(
                    || -> FxHashMap<String, String> {
                        if let Some(ref mods) = py_modules {
                            mods.python_files
                                .par_iter()
                                .filter_map(|p| universe.load_text(p).ok().map(|t| (p.clone(), t)))
                                .collect()
                        } else {
                            FxHashMap::default()
                        }
                    },
                    || {
                        if cache_enabled {
                            let (ph, mh) = crate::cmd_facts::hash_policy_and_manifests(universe);
                            let pl = crate::cmd_facts::hash_py_layout(universe);
                            let tl = crate::cmd_facts::hash_ts_layout(universe);
                            (ph, mh, pl, tl)
                        } else {
                            (String::new(), String::new(), String::new(), String::new())
                        }
                    },
                )
            },
        );

    let scan_phase = || -> Result<ScanPhaseOut, String> {
        let mut scans = BTreeMap::new();
        let mut diagnostics = Vec::new();
        let mut scans_updated = false;
        if cache_enabled {
            let prev_exists = prev_loaded.is_some();
            let (prev_index, mut prev_py_shards, mut prev_ts_shards): (
                Option<_>,
                PyShards,
                TsShards,
            ) = match prev_loaded {
                Some(loaded) => {
                    let mut pys = Vec::with_capacity(SHARD_COUNT);
                    let mut tss = Vec::with_capacity(SHARD_COUNT);
                    for shard_opt in loaded.shards {
                        match shard_opt {
                            Some(shard) => {
                                pys.push(Some(shard.py));
                                tss.push(Some(shard.ts));
                            }
                            None => {
                                pys.push(None);
                                tss.push(None);
                            }
                        }
                    }
                    (Some(loaded.index), pys, tss)
                }
                None => (
                    None,
                    (0..SHARD_COUNT).map(|_| None).collect(),
                    (0..SHARD_COUNT).map(|_| None).collect(),
                ),
            };
            let py_base_eligible = prev_index.as_ref().filter(|idx| {
                idx.policy_sha256 == policy_hash
                    && idx.manifests_sha256 == manifests_hash
                    && idx.py_layout_sha256 == py_layout_hash
                    && !idx.sources_sha256.is_empty()
            });
            let ts_eligible_saved_at = prev_index
                .as_ref()
                .filter(|idx| {
                    idx.policy_sha256 == policy_hash && idx.ts_layout_sha256 == ts_layout_hash
                })
                .map(|idx| idx.saved_at_ns);
            let (roles_res, (py_res, ts_res)) = rayon::join(
                || {
                    check_roles(
                        universe,
                        root_roles.unwrap_or(&empty_roles),
                        None,
                        &py_texts,
                    )
                },
                || {
                    rayon::join(
                        || -> Result<PyShardOut, String> {
                            let Some(ref mods) = py_modules else {
                                let dirty = if prev_py_shards
                                    .iter()
                                    .any(|s| s.as_ref().is_some_and(|m| !m.is_empty()))
                                {
                                    [true; SHARD_COUNT]
                                } else {
                                    [false; SHARD_COUNT]
                                };
                                return Ok((
                                    String::new(),
                                    (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect(),
                                    dirty,
                                ));
                            };
                            let sources = python_sources(&manifests, &policy, mods, &py_texts)?;
                            let shared = ScannerShared::from_policy(&policy);
                            let sources_hash = crate::cmd_facts::hash_sources(&sources);
                            let eligible_saved_at = py_base_eligible
                                .filter(|idx| idx.sources_sha256 == sources_hash)
                                .map(|idx| idx.saved_at_ns);
                            let taken = std::mem::take(&mut prev_py_shards);
                            scan_python_sharded(
                                universe,
                                mods,
                                &py_texts,
                                &sources,
                                &shared,
                                eligible_saved_at,
                                taken,
                            )
                        },
                        || -> Result<TsShardOut, String> {
                            let Some(ref ts_cfg) = ts_cfg_opt else {
                                let dirty = if prev_ts_shards
                                    .iter()
                                    .any(|s| s.as_ref().is_some_and(|m| !m.is_empty()))
                                {
                                    [true; SHARD_COUNT]
                                } else {
                                    [false; SHARD_COUNT]
                                };
                                return Ok((
                                    (0..SHARD_COUNT).map(|_| Some(BTreeMap::new())).collect(),
                                    dirty,
                                ));
                            };
                            let ts_all = typescript_files(universe, ts_cfg);
                            let taken = std::mem::take(&mut prev_ts_shards);
                            scan_typescript_sharded(
                                universe,
                                &ts_all,
                                ts_cfg,
                                ts_eligible_saved_at,
                                taken,
                            )
                        },
                    )
                },
            );
            diagnostics.extend(roles_res?);
            let (sources_hash, mut py_shards, py_dirty) = py_res?;
            let (mut ts_shards, ts_dirty) = ts_res?;
            let dirty_shards: Vec<usize> = (0..SHARD_COUNT)
                .filter(|&i| py_dirty[i] || ts_dirty[i])
                .collect();
            if let Some(cache_ctx) = cache
                && (!dirty_shards.is_empty() || !prev_exists)
            {
                scans_updated = true;
                let to_write: Vec<(usize, ScansShard)> = dirty_shards
                    .iter()
                    .map(|&idx| {
                        let shard = ScansShard {
                            py: py_shards[idx].take().unwrap_or_default(),
                            ts: ts_shards[idx].take().unwrap_or_default(),
                        };
                        (idx, shard)
                    })
                    .collect();
                to_write.par_iter().for_each(|(idx, shard)| {
                    save_scans_shard(cache_ctx, *idx, shard);
                });
                for (idx, shard) in to_write {
                    py_shards[idx] = Some(shard.py);
                    ts_shards[idx] = Some(shard.ts);
                }
                if let Some(index) = new_scans_index(ScansIndexPayload {
                    saved_at_ns,
                    policy_sha256: policy_hash,
                    manifests_sha256: manifests_hash,
                    py_layout_sha256: py_layout_hash,
                    sources_sha256: sources_hash,
                    ts_layout_sha256: ts_layout_hash,
                }) {
                    save_scans_index(cache_ctx, &index);
                }
            }
            for map in py_shards.into_iter().flatten() {
                for (p, entry) in map {
                    scans.insert(p, entry.scan);
                }
            }
            for map in ts_shards.into_iter().flatten() {
                for (p, entry) in map {
                    scans.insert(p, entry.scan);
                }
            }
        } else {
            // Uncached / partial (`--changed`) path.
            let (roles_res, (py_res, ts_res)) = rayon::join(
                || {
                    check_roles(
                        universe,
                        root_roles.unwrap_or(&empty_roles),
                        only,
                        &py_texts,
                    )
                },
                || {
                    rayon::join(
                        || -> Result<BTreeMap<String, FileScan>, String> {
                            let Some(ref mods) = py_modules else {
                                return Ok(BTreeMap::new());
                            };
                            let selected_py: Vec<String> = match only {
                                None => mods.python_files.clone(),
                                Some(c) => mods
                                    .python_files
                                    .iter()
                                    .filter(|p| c.contains(p.as_str()))
                                    .cloned()
                                    .collect(),
                            };
                            let sources = python_sources(&manifests, &policy, mods, &py_texts)?;
                            let shared = ScannerShared::from_policy(&policy);
                            let py_results: Vec<Result<(String, FileScan), String>> = selected_py
                                .par_iter()
                                .map(|path| {
                                    let text = py_texts
                                        .get(path.as_str())
                                        .ok_or_else(|| format!("{path}: cannot read"))?;
                                    let scan =
                                        scan_python_source(mods, path, text, &sources, &shared)?;
                                    Ok((path.clone(), scan))
                                })
                                .collect();
                            let mut out = BTreeMap::new();
                            for r in py_results {
                                let (p, s) = r?;
                                out.insert(p, s);
                            }
                            if only.is_some() {
                                let mut needed_conftests = BTreeSet::new();
                                for s in out.values() {
                                    if let Some(ref py) = s.python
                                        && (!py.fixtures.requests.is_empty()
                                            || !py.fixtures.plugins.is_empty())
                                    {
                                        let mut dir = crate::model::parent_of(&s.path);
                                        loop {
                                            let cand = if dir.is_empty() {
                                                "conftest.py".to_string()
                                            } else {
                                                format!("{dir}/conftest.py")
                                            };
                                            if universe.files.contains(&cand)
                                                && !out.contains_key(&cand)
                                            {
                                                needed_conftests.insert(cand);
                                            }
                                            if dir.is_empty() {
                                                break;
                                            }
                                            dir = crate::model::parent_of(dir);
                                        }
                                    }
                                }
                                for cp in needed_conftests {
                                    if let Some(text) = py_texts.get(&cp) {
                                        out.insert(
                                            cp.clone(),
                                            scan_python_source(mods, &cp, text, &sources, &shared)?,
                                        );
                                    }
                                }
                                loop {
                                    let mut missing = BTreeSet::new();
                                    for s in out.values() {
                                        if let Some(ref py) = s.python {
                                            for (plug, _) in &py.fixtures.plugins {
                                                if let Some(file) = mods
                                                    .resolve_module_root(plug)
                                                    .and_then(|m| m.file)
                                                    && !out.contains_key(&file)
                                                {
                                                    missing.insert(file);
                                                }
                                            }
                                        }
                                    }
                                    if missing.is_empty() {
                                        break;
                                    }
                                    for mp in missing {
                                        if let Some(text) = py_texts.get(&mp) {
                                            out.insert(
                                                mp.clone(),
                                                scan_python_source(
                                                    mods, &mp, text, &sources, &shared,
                                                )?,
                                            );
                                        }
                                    }
                                }
                            }
                            Ok(out)
                        },
                        || -> Result<BTreeMap<String, FileScan>, String> {
                            let Some(ref ts_cfg) = ts_cfg_opt else {
                                return Ok(BTreeMap::new());
                            };
                            let ts_all = typescript_files(universe, ts_cfg);
                            let selected_ts: Vec<String> = match only {
                                None => ts_all,
                                Some(c) => ts_all
                                    .into_iter()
                                    .filter(|p| c.contains(p.as_str()))
                                    .collect(),
                            };
                            scan_typescript_files(universe, &selected_ts, ts_cfg)
                        },
                    )
                },
            );
            diagnostics.extend(roles_res?);
            for (p, s) in py_res? {
                scans.insert(p, s);
            }
            for (p, s) in ts_res? {
                scans.insert(p, s);
            }
        }
        Ok((scans, diagnostics, scans_updated))
    };
    let (scan_phase_res, budget_out) = match budget_inputs {
        Some(inputs) => {
            let (sr, bo) = rayon::join(scan_phase, || {
                budgets::emit(
                    universe,
                    root_roles.unwrap_or(&empty_roles),
                    only,
                    inputs,
                    &py_texts,
                )
            });
            (sr, Some(bo))
        }
        None => (scan_phase(), None),
    };
    let (scans, extra_diags, scans_updated) = scan_phase_res?;
    diagnostics.extend(extra_diags);

    let judged_paths: Vec<String> = scans
        .keys()
        .filter(|p| only.is_none_or(|c| c.contains(p.as_str())))
        .cloned()
        .collect();
    let judged_scans: Vec<&FileScan> = judged_paths.iter().map(|p| &scans[p]).collect();
    let all_scans: Vec<&FileScan> = scans.values().collect();
    let (loaders, externals, owners) = declared_sites(&manifests);

    let mut facts: Vec<Fact> = judged_scans
        .iter()
        .flat_map(|s| s.facts.iter().cloned())
        .collect();
    // _load_facts
    for (dir, m) in &manifests {
        for (name, target_dirs) in &m.loads {
            let src = if dir.is_empty() {
                name.clone()
            } else {
                format!("{dir}/{name}")
            };
            for target in target_dirs {
                facts.push(Fact {
                    src: src.clone(),
                    dst: target.clone(),
                    line: m.line_of(name),
                    kind: crate::model::FactKind::Load,
                    names: Vec::new(),
                    detail: format!("[loads] {target}"),
                });
            }
        }
    }
    if let Some(ref mods) = py_modules {
        let (added, unread) = python_facts(mods, &scans, &judged_scans, only)?;
        facts.extend(added);
        diagnostics.extend(unread);
    }

    let (projections, found, needed) = judge_facts(&facts, &manifests);
    diagnostics.extend(found);
    diagnostics.extend(source_diagnostics(
        &judged_scans,
        &loaders,
        &externals,
        &owners,
    ));
    let approved = policy.reasons("approved-patches", "files");
    diagnostics.extend(patch_diagnostics(&judged_scans, &approved, &facts));
    diagnostics.extend(ambient_diagnostics(&judged_scans, &manifests));
    diagnostics.extend(type_cast_diagnostics(&judged_scans));
    diagnostics.extend(any_collaborator_diagnostics(&judged_scans));
    let mut purity_diags = purity_diagnostics(&all_scans, &judged_scans, &manifests, &policy);
    if let Some(ref mods) = py_modules {
        for ruled in python_rules(mods, &scans, &judged_scans, &manifests, &policy) {
            if ruled.code.is_purity() {
                purity_diags.push(ruled);
            } else {
                diagnostics.push(ruled);
            }
        }
    }

    let mut inert = Vec::new();
    if only.is_none() {
        let (export_diags, _) = stale_exports(&manifests, &projections);
        purity_diags.extend(export_diags);
        let se = stale_edges(&manifests, &needed);
        let sl = stale_sites(&scans, &loaders, None);
        let sx = stale_sites(&scans, &externals, Some(EXTERNAL_FORMS));
        let sd = stale_sites(&scans, &owners, Some(DYNAMIC_ATTR_FORMS));
        diagnostics.extend(stale_diagnostics(&manifests, &se, &sl, &sx, &sd));
        diagnostics.extend(stale_roots(&scans, &manifests));
        inert = inert_roots(&manifests, &scans, &universe.files, &policy, &enabled);
        if let Some(ref mods) = py_modules {
            diagnostics.extend(stale_readers(mods, &policy));
        }
        let patch_counts: FxHashMap<String, usize> = scans
            .iter()
            .map(|(p, s)| (p.clone(), s.patches.len()))
            .collect();
        diagnostics.extend(stale_approvals(&policy, &universe.files, &patch_counts));
        diagnostics.extend(paid_ratchet(&manifests, &purity_diags));
    }
    diagnostics.extend(comments::check_comments(universe, &policy, only));
    let mut all_diags = diagnostics.clone();
    all_diags.extend(purity_diags.iter().cloned());
    let distinct = distinct_diagnostics(all_diags);
    let verdict = ledger::reconcile(&distinct, &manifests, &|path| {
        only.is_none_or(|c| c.contains(path))
    });

    Ok((
        Analysis {
            policy,
            enabled,
            manifests,
            py_texts,
            scans,
            facts,
            needed,
            projections,
            diagnostics: distinct,
            purity_diags,
            verdict,
            inert,
        },
        scans_updated,
        budget_out,
    ))
}

pub fn run_check_cached(
    root: &std::path::Path,
    cache: &crate::scan_cache::ScanCacheContext,
) -> Option<(i32, Vec<String>, Vec<String>)> {
    let res = crate::scan_cache::load_valid_check(cache, root)?;
    if let Some(ref md) = res.budget_markdown {
        let out_path = root.join(".cache/meizel/budgets.md");
        if !out_path.is_file() {
            let _ = out_path
                .parent()
                .map(std::fs::create_dir_all)
                .unwrap_or(Ok(()))
                .and_then(|()| std::fs::write(&out_path, md));
        }
    }
    Some((res.exit_code, res.stdout, res.stderr))
}

pub fn save_check_cache(
    universe: &Universe,
    outcome: &CheckOutcome,
    cache: &crate::scan_cache::ScanCacheContext,
) {
    if !cache.enabled {
        return;
    }
    let dirs: Vec<String> = universe.dirs.iter().cloned().collect();
    crate::scan_cache::save_check(
        cache,
        &universe.root,
        &dirs,
        &universe.files_sorted,
        crate::scan_cache::CachedCheckResult {
            exit_code: outcome.exit_code,
            stdout: outcome.stdout.clone(),
            stderr: outcome.stderr.clone(),
            budget_markdown: outcome.budget_markdown.clone(),
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub fn run_check_with_cache(
    universe: &Universe,
    targets: &[String],
    only: Option<&FxHashSet<String>>,
    limit: Option<usize>,
    budget_inputs: &[String],
    want_parity: bool,
    want_facts_full: bool,
    cache: &ScanCacheContext,
) -> Result<(CheckOutcome, bool), String> {
    let (analysis_res, untracked_raw) = rayon::join(
        || analyze_with_cache(universe, only, Some(cache), Some(budget_inputs)),
        || universe.untracked_files(SOURCE_EXTENSIONS),
    );
    let (analysis, scans_updated, budget_out) = analysis_res?;
    let Analysis {
        manifests,
        scans,
        facts,
        verdict,
        inert,
        ..
    } = analysis;

    // Build output lines matching Python meizel check byte-for-byte
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let (b_out, b_err, budget_markdown) = budget_out.unwrap_or_default();
    let untracked: Vec<String> = untracked_raw
        .into_iter()
        .filter(|p| {
            targets.is_empty()
                || within_any(p, targets)
                || targets.iter().any(|t| {
                    !t.is_empty()
                        && !universe.dirs.contains(t.as_str())
                        && crate::model::parent_of(t) == crate::model::parent_of(p)
                })
        })
        .collect();
    if !untracked.is_empty() {
        let sample = untracked
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        stderr.push(format!(
            "meizel: warning: {} untracked source/manifest file(s) are invisible to git-indexed analysis (e.g. {sample}); run 'git add -N {}' to include them",
            untracked.len(),
            untracked[0]
        ));
    }

    let py_count = scans
        .values()
        .filter(|s| s.language == Language::Python)
        .count();
    let ts_count = scans
        .values()
        .filter(|s| s.language == Language::TypeScript)
        .count();
    let coverage_line = format!(
        "meizel: analyzed {py_count} Python files (stdlib AST), {ts_count} TypeScript files (compiler AST); selection and rule coverage follow repository policy"
    );
    let scope_prefix = match only {
        None => String::new(),
        Some(c) => format!("{} changed paths, ", c.len()),
    };
    let ok_line = format!(
        "meizel: ok ({scope_prefix}{} fact edges, {} manifests{}); implemented checks passed for the reported scope; not a semantic purity proof or test-resource assessment",
        facts.len(),
        manifests.len(),
        ledger::account_line(&manifests, &scans)
    );

    stdout.push(coverage_line.clone());
    stdout.extend(b_out);
    stderr.extend(b_err);
    for (mpath, warning) in &inert {
        if reports_manifest(mpath, targets, &universe.dirs) {
            stderr.push(warning.clone());
        }
    }

    let mut chosen: Vec<Diagnostic> = {
        let mut uniq: FxHashMap<(String, usize, String, String), Diagnostic> = FxHashMap::default();
        for d in verdict {
            if targets.is_empty() || within_any(&d.path, targets) {
                uniq.insert(
                    (
                        d.path.clone(),
                        d.line,
                        d.code.as_str().to_string(),
                        d.message.clone(),
                    ),
                    d,
                );
            }
        }
        uniq.into_values().collect()
    };
    chosen.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.code.cmp(&b.code))
            .then(a.message.cmp(&b.message))
    });

    let parity = if want_parity {
        let mut facts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for f in &facts {
            *facts_by_kind
                .entry(f.kind.as_str().to_string())
                .or_insert(0) += 1;
        }
        let debt_total: usize = manifests
            .values()
            .map(|m| crate::debt::total(&m.debt))
            .sum();
        let debt_dirs = manifests.values().filter(|m| !m.debt.is_empty()).count();
        let injected_sites: usize = scans.values().map(|s| s.injected.len()).sum();
        let mut fact_samples: Vec<String> = facts
            .iter()
            .map(|f| format!("{}:{}:{}:{}", f.src, f.line, f.kind.as_str(), f.dst))
            .collect();
        fact_samples.sort();
        fact_samples.truncate(20);
        Some(ParityDump {
            python_files: py_count,
            typescript_files: ts_count,
            fact_count: facts.len(),
            manifest_count: manifests.len(),
            verdict_count: chosen.len(),
            debt_total,
            debt_dirs,
            injected_sites,
            coverage_line,
            ok_line: ok_line.clone(),
            diagnostics: chosen
                .iter()
                .map(|d| ParityDiag {
                    path: d.path.clone(),
                    line: d.line,
                    code: d.code.as_str().to_string(),
                    message: d.message.clone(),
                })
                .collect(),
            facts_by_kind,
            facts_digest_sample: fact_samples,
        })
    } else {
        None
    };

    let exit_code = if chosen.is_empty() {
        stdout.push(ok_line);
        0
    } else {
        let shown = match limit {
            Some(l) => &chosen[..l.min(chosen.len())],
            None => &chosen[..],
        };
        for d in shown {
            stdout.push(d.render());
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for d in &chosen {
            *counts.entry(d.code.as_str()).or_insert(0) += 1;
        }
        let detail = counts
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join(", ");
        let omitted = if shown.len() < chosen.len() {
            format!(" ({} not shown)", chosen.len() - shown.len())
        } else {
            String::new()
        };
        stderr.push(format!(
            "meizel: {} violations{omitted} [{detail}]",
            chosen.len()
        ));
        1
    };

    let facts_full = if want_facts_full {
        let mut rows: Vec<(String, usize, String, String)> = facts
            .iter()
            .map(|f| {
                (
                    f.src.clone(),
                    f.line,
                    f.kind.as_str().to_string(),
                    f.dst.clone(),
                )
            })
            .collect();
        rows.sort();
        Some(rows)
    } else {
        None
    };

    Ok((
        CheckOutcome {
            exit_code,
            stdout,
            stderr,
            budget_markdown,
            parity,
            facts_full,
        },
        scans_updated,
    ))
}
