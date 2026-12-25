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
use crate::py_scanner::{ScannerShared, scan_python_source};
use crate::roles::check_roles;
use crate::rule::{
    ambient_diagnostics, any_collaborator_diagnostics, approval_problems, declared_sites,
    inert_roots, judge_facts, paid_ratchet, patch_diagnostics, purity_diagnostics,
    source_diagnostics, stale_approvals, stale_diagnostics, stale_edges, stale_exports,
    stale_roots, stale_sites, type_cast_diagnostics,
};
use crate::ts_config::{load_ts_config, typescript_files};
use crate::ts_scanner::scan_typescript_files;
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
    pub parity: ParityDump,
    pub facts_full: Vec<(String, usize, String, String)>,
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
    let mut scans: BTreeMap<String, FileScan> = BTreeMap::new();
    let py_modules = if py_enabled {
        Some(PythonModules::build(universe)?)
    } else {
        None
    };

    // Load Python source files once in parallel, and share across roles, py scan, and budgets.
    let py_texts: FxHashMap<String, String> = if let Some(ref mods) = py_modules {
        mods.python_files
            .par_iter()
            .filter_map(|p| universe.load_text(p).ok().map(|t| (p.clone(), t)))
            .collect()
    } else {
        FxHashMap::default()
    };

    let ts_cfg_opt = if ts_enabled {
        Some(load_ts_config(&policy)?)
    } else {
        None
    };

    // Run role checks, Python AST scans, and TypeScript AST scans in parallel.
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
                            let scan = scan_python_source(mods, path, text, &sources, &shared)?;
                            Ok((path.clone(), scan))
                        })
                        .collect();
                    let mut out = BTreeMap::new();
                    for r in py_results {
                        let (p, s) = r?;
                        out.insert(p, s);
                    }
                    // Companions for --changed runs (ancestor conftests + pytest_plugins)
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
                                    if universe.files.contains(&cand) && !out.contains_key(&cand) {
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
                                        if let Some(file) =
                                            mods.resolve_module_root(plug).and_then(|m| m.file)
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
                                        scan_python_source(mods, &mp, text, &sources, &shared)?,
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

    Ok(Analysis {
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
    })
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
    scans: &BTreeMap<String, FileScan>,
    cache: &crate::scan_cache::ScanCacheContext,
) {
    if !cache.enabled {
        return;
    }
    let dirs: Vec<String> = universe.dirs.iter().cloned().collect();
    let budget_markdown =
        std::fs::read_to_string(universe.root.join(".cache/meizel/budgets.md")).ok();
    crate::scan_cache::save_check(
        cache,
        &universe.root,
        &dirs,
        &universe.files_sorted,
        crate::scan_cache::CachedCheckResult {
            exit_code: outcome.exit_code,
            stdout: outcome.stdout.clone(),
            stderr: outcome.stderr.clone(),
            budget_markdown,
        },
    );
    let (policy_hash, manifests_hash) = crate::cmd_facts::hash_policy_and_manifests(universe);
    let layout_hash = crate::cmd_facts::hash_py_layout(universe);
    let saved_at_ns = crate::scan_cache::now_ns();
    let py_scans: BTreeMap<String, crate::scan_cache::CachedPyScan> = scans
        .iter()
        .filter(|(_, s)| s.language == Language::Python)
        .filter_map(|(path, scan)| {
            let full = universe.root.join(path);
            let sig = crate::scan_cache::file_sig(&full)?;
            let sha256 = if sig.mtime_ns() >= saved_at_ns - 2_000_000_000 {
                crate::scan_cache::sha256_file(&full).unwrap_or_default()
            } else {
                String::new()
            };
            Some((
                path.clone(),
                crate::scan_cache::CachedPyScan {
                    sig,
                    sha256,
                    scan: scan.clone(),
                },
            ))
        })
        .collect();
    if let Some(entry) = crate::scan_cache::new_scans_entry(
        &universe.root,
        &dirs,
        &universe.files_sorted,
        crate::scan_cache::ScansPayload {
            policy_sha256: policy_hash,
            manifests_sha256: manifests_hash,
            py_layout_sha256: layout_hash,
            py_scans,
        },
    ) {
        crate::scan_cache::save_scans(cache, &entry);
    }
}

pub fn run_check_with_scans(
    universe: &Universe,
    targets: &[String],
    only: Option<&FxHashSet<String>>,
    limit: Option<usize>,
    budget_inputs: &[String],
) -> Result<(CheckOutcome, BTreeMap<String, FileScan>), String> {
    let analysis = analyze(universe, only)?;
    let Analysis {
        manifests,
        py_texts,
        scans,
        facts,
        verdict,
        inert,
        ..
    } = analysis;
    let root_roles = manifests.get("").map(|m| &m.roles);
    let empty_roles = BTreeMap::new();

    // Build output lines matching Python meizel check byte-for-byte
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let (untracked_raw, (b_out, b_err)) = rayon::join(
        || universe.untracked_files(SOURCE_EXTENSIONS),
        || {
            budgets::emit(
                universe,
                root_roles.unwrap_or(&empty_roles),
                only,
                budget_inputs,
                &py_texts,
            )
        },
    );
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

    let parity = ParityDump {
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

    let mut facts_full: Vec<(String, usize, String, String)> = facts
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
    facts_full.sort();

    Ok((
        CheckOutcome {
            exit_code,
            stdout,
            stderr,
            parity,
            facts_full,
        },
        scans,
    ))
}
