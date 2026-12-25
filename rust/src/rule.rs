use std::collections::{BTreeMap, BTreeSet};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::debt;
use crate::graph::reachable;
use crate::manifest::{Manifest, effective_purity, manifest_path, unlicensed};
use crate::model::{
    Code, DYNAMIC_ATTR_FORMS, DebtKey, Diagnostic, EXTERNAL_FORMS, Fact, FactKind, FileScan,
    Language, Patch, within,
};
use crate::policy::{POLICY, Policy};
use crate::tables::item_reads;

const PRUNE: &str = "run `python -m meizel sync --prune` to remove it";

#[derive(Debug, Clone)]
pub struct Projection {
    pub fact: Fact,
    pub lca: String,
    pub cf: String,
    pub ct: String,
    pub steps: Vec<(String, String)>,
}

impl Projection {
    pub fn exempt(&self) -> bool {
        if self.fact.kind != FactKind::Fixture || !self.fact.dst.ends_with("conftest.py") {
            return false;
        }
        let owner = crate::model::parent_of(&self.fact.dst);
        owner.is_empty() || within(&self.fact.src, owner)
    }

    pub fn relative(&self) -> (&str, &str) {
        let cut = if self.lca.is_empty() {
            0
        } else {
            self.lca.len() + 1
        };
        (&self.fact.src[cut..], &self.fact.dst[cut..])
    }

    pub fn debt_key(&self, name: Option<&str>) -> DebtKey {
        let (src, dst) = self.relative();
        let key = match name {
            Some(n) => format!("{src} -> {dst}#{n}"),
            None => format!("{src} -> {dst}"),
        };
        DebtKey {
            owner: self.lca.clone(),
            key,
        }
    }

    pub fn site(&self) -> (String, usize) {
        if self.fact.kind == FactKind::Load {
            (
                manifest_path(crate::model::parent_of(&self.fact.src)),
                self.fact.line,
            )
        } else {
            (self.fact.src.clone(), self.fact.line)
        }
    }
}

pub type ProjectedPair = (String, String, String, Vec<(String, String)>);

pub fn project_pair(src: &str, dst: &str) -> Option<ProjectedPair> {
    if src == dst {
        return None;
    }
    let sp: Vec<&str> = src.split('/').collect();
    let dp: Vec<&str> = dst.split('/').collect();
    let mut depth = 0usize;
    while depth + 1 < sp.len() && depth + 1 < dp.len() && sp[depth] == dp[depth] {
        depth += 1;
    }
    if sp[depth] == dp[depth] {
        return None;
    }
    let steps: Vec<(String, String)> = (depth + 1..dp.len())
        .map(|i| (dp[..i].join("/"), dp[i].to_string()))
        .collect();
    Some((
        sp[..depth].join("/"),
        sp[depth].to_string(),
        dp[depth].to_string(),
        steps,
    ))
}

pub fn is_private_name(name: &str) -> bool {
    name.starts_with('_') && !(name.starts_with("__") && name.ends_with("__"))
}

fn where_dir(d: &str) -> &str {
    if d.is_empty() { "." } else { d }
}

fn steps_clean(steps: &[(String, String)], manifests: &BTreeMap<String, Manifest>) -> bool {
    let last = steps.len().saturating_sub(1);
    for (pos, (dir, child)) in steps.iter().enumerate() {
        if crate::model::DOOR_FILES.contains(&child.as_str()) && pos == last {
            continue;
        }
        if crate::model::is_private_module(child) {
            return false;
        }
        match manifests.get(dir) {
            Some(m) if m.export_set.contains(child.as_str()) => {}
            _ => return false,
        }
    }
    true
}

fn undeclared_diag(proj: &Projection, manifests: &BTreeMap<String, Manifest>) -> Diagnostic {
    let (path, line) = proj.site();
    let mut hints = vec![
        format!(
            "L = {}; local edge {} -> {}",
            where_dir(&proj.lca),
            proj.cf,
            proj.ct
        ),
        format!(
            "to declare it, add to {}:  [uses]  \"{}\" = [..., \"{}\"]",
            manifest_path(&proj.lca),
            proj.cf,
            proj.ct
        ),
    ];
    if let Some(m) = manifests.get(&proj.lca) {
        let narrowed = m.narrowed(&proj.cf, &proj.ct);
        if !narrowed.is_empty() {
            let listing = narrowed
                .iter()
                .map(|(s, d)| format!("{s} -> {d}"))
                .collect::<Vec<_>>()
                .join(", ");
            hints.push(format!(
                "{} -> {} is declared only for narrowed endpoints ({listing}); this fact is outside them: fix the code, or ask for the narrowing to be widened",
                proj.cf, proj.ct
            ));
        }
        let g = m.graph();
        if reachable(&g, &proj.ct).contains(&proj.cf) {
            hints.push(format!(
                "declaring it closes a cycle ({} already reaches {}); use a public door or inject the collaborator instead",
                proj.ct, proj.cf
            ));
        }
    }
    Diagnostic {
        path,
        line,
        code: Code::UndeclaredEdge,
        message: format!(
            "{} ({}) is not declared",
            proj.fact.edge(),
            proj.fact.detail
        ),
        hints,
        debt: Some(proj.debt_key(None)),
    }
}

fn blocked_diag(proj: &Projection, manifests: &BTreeMap<String, Manifest>) -> Option<Diagnostic> {
    let last = proj.steps.len().saturating_sub(1);
    let (path, line) = proj.site();
    for (pos, (dir, child)) in proj.steps.iter().enumerate() {
        if crate::model::DOOR_FILES.contains(&child.as_str()) && pos == last {
            continue;
        }
        if crate::model::is_private_module(child) {
            return Some(Diagnostic {
                path,
                line,
                code: Code::PrivateModule,
                message: format!(
                    "{} ({}) goes through the underscore child {}",
                    proj.fact.edge(),
                    proj.fact.detail,
                    crate::model::py_repr(child)
                ),
                hints: vec![format!(
                    "{} is private to {} and cannot be exported; import its door `{}/__init__.py` or a sibling that is exported",
                    crate::model::py_repr(child),
                    where_dir(dir),
                    where_dir(dir)
                )],
                debt: Some(proj.debt_key(None)),
            });
        }
        if !manifests
            .get(dir)
            .is_some_and(|m| m.export_set.contains(child.as_str()))
        {
            return Some(Diagnostic {
                path,
                line,
                code: Code::NotExported,
                message: format!(
                    "{} ({}) enters {} through {}, which is not exported",
                    proj.fact.edge(),
                    proj.fact.detail,
                    where_dir(dir),
                    crate::model::py_repr(child)
                ),
                hints: vec![format!(
                    "add to {}:  exports = [..., \"{child}\"]; or use the door `{}/__init__.py`",
                    manifest_path(dir),
                    where_dir(dir)
                )],
                debt: Some(proj.debt_key(None)),
            });
        }
    }
    None
}

fn private_name_diags(proj: &Projection) -> Vec<Diagnostic> {
    let (path, line) = proj.site();
    let mut out = Vec::new();
    for name in &proj.fact.names {
        if is_private_name(name) {
            out.push(Diagnostic {
                path: path.clone(),
                line,
                code: Code::PrivateName,
                message: format!(
                    "{} uses {}, which is private to {}",
                    proj.fact.edge(),
                    crate::model::py_repr(name),
                    proj.fact.dst
                ),
                hints: vec![
                    "underscore names belong to the file that defines them, tests included; use a public name".to_string(),
                ],
                debt: Some(proj.debt_key(Some(name))),
            });
        }
    }
    out
}

pub type NeededMap = FxHashMap<(String, String, String), Vec<Fact>>;

enum PairCacheEntry {
    SelfLoop,
    Clean {
        lca: String,
        cf: String,
        ct: String,
        steps: Vec<(String, String)>,
        covered: Vec<(String, String)>,
    },
    Slow {
        lca: String,
        cf: String,
        ct: String,
        steps: Vec<(String, String)>,
    },
}

pub fn judge_facts(
    facts: &[Fact],
    manifests: &BTreeMap<String, Manifest>,
) -> (Vec<Projection>, Vec<Diagnostic>, NeededMap) {
    let mut pairs: FxHashMap<(&str, &str), PairCacheEntry> = FxHashMap::default();
    let mut projections = Vec::with_capacity(facts.len());
    let mut found = Vec::new();
    let mut needed: NeededMap = FxHashMap::default();

    for fact in facts {
        let key = (fact.src.as_str(), fact.dst.as_str());
        let entry = pairs.entry(key).or_insert_with(|| {
            let Some((lca, cf, ct, steps)) = project_pair(&fact.src, &fact.dst) else {
                return PairCacheEntry::SelfLoop;
            };
            let Some(m) = manifests.get(&lca) else {
                return PairCacheEntry::Slow { lca, cf, ct, steps };
            };
            if fact.dst.ends_with("conftest.py") || m.back.contains(&(cf.clone(), ct.clone())) {
                return PairCacheEntry::Slow { lca, cf, ct, steps };
            }
            let cut = if lca.is_empty() { 0 } else { lca.len() + 1 };
            let covered = m.covering(&fact.src[cut..], &fact.dst[cut..]);
            if covered.is_empty() || !steps_clean(&steps, manifests) {
                return PairCacheEntry::Slow { lca, cf, ct, steps };
            }
            PairCacheEntry::Clean {
                lca,
                cf,
                ct,
                steps,
                covered,
            }
        });
        match entry {
            PairCacheEntry::SelfLoop => continue,
            PairCacheEntry::Clean {
                lca,
                cf,
                ct,
                steps,
                covered,
            } => {
                let proj = Projection {
                    fact: fact.clone(),
                    lca: lca.clone(),
                    cf: cf.clone(),
                    ct: ct.clone(),
                    steps: steps.clone(),
                };
                if !fact.names.is_empty() {
                    found.extend(private_name_diags(&proj));
                }
                for (s, t) in covered {
                    needed
                        .entry((lca.clone(), s.clone(), t.clone()))
                        .or_default()
                        .push(fact.clone());
                }
                projections.push(proj);
            }
            PairCacheEntry::Slow { lca, cf, ct, steps } => {
                let proj = Projection {
                    fact: fact.clone(),
                    lca: lca.clone(),
                    cf: cf.clone(),
                    ct: ct.clone(),
                    steps: steps.clone(),
                };
                let exempt = proj.exempt();
                let manifest = manifests.get(&proj.lca);
                if !exempt {
                    let (rs, rd) = proj.relative();
                    let covered = manifest.map(|m| m.covering(rs, rd)).unwrap_or_default();
                    if covered.is_empty() {
                        found.push(undeclared_diag(&proj, manifests));
                    }
                    if let Some(b) = blocked_diag(&proj, manifests) {
                        found.push(b);
                    }
                    if manifest
                        .is_some_and(|m| m.back.contains(&(proj.cf.clone(), proj.ct.clone())))
                    {
                        let (path, line) = proj.site();
                        found.push(Diagnostic {
                            path,
                            line,
                            code: Code::CycleEdge,
                            message: format!(
                                "{} ({}) closes a cycle: {} -> {} is a back-edge of {}",
                                proj.fact.edge(),
                                proj.fact.detail,
                                proj.cf,
                                proj.ct,
                                where_dir(&proj.lca)
                            ),
                            hints: vec![
                                "break the cycle: use a public door, inject the collaborator, or move the code so the dependency points the other way".to_string(),
                            ],
                            debt: Some(proj.debt_key(None)),
                        });
                    }
                    for (s, t) in covered {
                        needed
                            .entry((proj.lca.clone(), s, t))
                            .or_default()
                            .push(fact.clone());
                    }
                }
                if !fact.names.is_empty() {
                    found.extend(private_name_diags(&proj));
                }
                projections.push(proj);
            }
        }
    }
    (projections, found, needed)
}

pub fn declared_sites(
    manifests: &BTreeMap<String, Manifest>,
) -> (FxHashSet<String>, FxHashSet<String>, FxHashSet<String>) {
    let mut loaders = FxHashSet::default();
    let mut externals = FxHashSet::default();
    let mut owners = FxHashSet::default();
    for (dir, m) in manifests {
        let join = |name: &str| {
            if dir.is_empty() {
                name.to_string()
            } else {
                format!("{dir}/{name}")
            }
        };
        for name in m.loads.keys() {
            loaders.insert(join(name));
        }
        for name in m.external.keys() {
            externals.insert(join(name));
        }
        for name in m.dynamic_attrs.keys() {
            owners.insert(join(name));
        }
    }
    (loaders, externals, owners)
}

pub fn source_diagnostics(
    scans: &[&FileScan],
    loaders: &FxHashSet<String>,
    externals: &FxHashSet<String>,
    owners: &FxHashSet<String>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for scan in scans {
        for p in &scan.problems {
            found.push(Diagnostic::plain(&scan.path, p.line, p.code, &p.message));
        }
        if loaders.contains(&scan.path) {
            continue;
        }
        let owner = crate::model::parent_of(&scan.path);
        let mpath = manifest_path(owner);
        let (code, subset) = match scan.language {
            Language::Python => (Code::Restricted, "Python"),
            Language::TypeScript => (Code::RestrictedTs, "TypeScript"),
        };
        for item in &scan.restricted {
            if externals.contains(&scan.path) && EXTERNAL_FORMS.contains(&item.form.as_str()) {
                continue;
            }
            if owners.contains(&scan.path) && DYNAMIC_ATTR_FORMS.contains(&item.form.as_str()) {
                continue;
            }
            let form = if item.detail.is_empty() {
                item.form.clone()
            } else {
                format!("{} {}", item.form, crate::model::py_repr(&item.detail))
            };
            let hint = match scan.language {
                Language::Python => crate::model::py_restricted_hint(&mpath),
                Language::TypeScript => crate::model::ts_restricted_hint(&item.form, &mpath),
            };
            found.push(Diagnostic {
                path: scan.path.clone(),
                line: item.line,
                code,
                message: format!("{form} is outside the restricted {subset} subset"),
                hints: vec![hint],
                debt: Some(DebtKey {
                    owner: owner.to_string(),
                    key: debt::file_key(owner, &scan.path, &form),
                }),
            });
        }
    }
    found
}

pub fn approval_problems(policy: &Policy) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for path in policy.reasons("approved-patches", "files").keys() {
        let refusal = if !crate::model::is_test_path(path) {
            Some(
                "is production code: approving a patch there would hide a dependency that should be injected",
            )
        } else {
            let name = crate::model::basename(path);
            if name.starts_with("test_")
                || name.ends_with("_test.py")
                || name.contains(".test.")
                || name.contains(".spec.")
            {
                Some("is a test module: a test that patches is converted, not approved")
            } else {
                None
            }
        };
        if let Some(msg) = refusal {
            found.push(Diagnostic::with_hints(
                POLICY,
                policy.line_of(path, Some("approved-patches.files")),
                Code::PolicySyntax,
                format!("[approved-patches.files] {} {msg}", crate::model::py_repr(path)),
                vec![
                    "approve only fixture infrastructure: a guard, a subprocess entry, a global setup".to_string(),
                ],
            ));
        }
    }
    found
}

pub fn stale_approvals(
    policy: &Policy,
    files: &FxHashSet<String>,
    patch_counts: &FxHashMap<String, usize>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for path in policy.reasons("approved-patches", "files").keys() {
        let problem = if !files.contains(path) {
            "names no tracked file"
        } else if patch_counts.get(path).copied().unwrap_or(0) == 0 {
            "patches nothing any more"
        } else {
            continue;
        };
        found.push(Diagnostic::with_hints(
            POLICY,
            policy.line_of(path, Some("approved-patches.files")),
            Code::StaleApproval,
            format!(
                "[approved-patches.files] {} {problem}",
                crate::model::py_repr(path)
            ),
            vec!["remove the entry".to_string()],
        ));
    }
    found
}

fn target_name(path: &str) -> String {
    if let Some(stem) = path.strip_suffix(".py") {
        let dotted = stem.replace('/', ".");
        dotted
            .strip_suffix(".__init__")
            .unwrap_or(&dotted)
            .to_string()
    } else {
        path.to_string()
    }
}

pub fn exempt_test_modules(facts: &[Fact]) -> FxHashSet<String> {
    let mut shipped = FxHashSet::default();
    for f in facts {
        if matches!(f.kind, FactKind::Import | FactKind::Patch)
            && !crate::model::is_test_file(&f.src)
        {
            shipped.insert(f.dst.as_str());
        }
    }
    let mut out = FxHashSet::default();
    for f in facts {
        if matches!(f.kind, FactKind::Import | FactKind::Patch)
            && crate::model::is_test_file(&f.dst)
            && !shipped.contains(f.dst.as_str())
        {
            out.insert(target_name(&f.dst));
        }
    }
    out
}

fn names_test_code(target: &str, modules: &FxHashSet<String>) -> bool {
    let mut candidate = target;
    while !candidate.is_empty() {
        if modules.contains(candidate) {
            return true;
        }
        match candidate.rsplit_once('.') {
            Some((head, _)) => candidate = head,
            None => return false,
        }
    }
    false
}

fn patch_message(patch: &Patch) -> String {
    if patch.code == Code::PatchRaisingFalse {
        return format!("{}(..., raising=False) on {}", patch.form, patch.target);
    }
    if patch.code == Code::TestSubclassOverride {
        return format!("a test subclass overrides {}", patch.target);
    }
    let suffix = if patch.imported {
        " (imported binding)"
    } else {
        ""
    };
    format!(
        "{} on {} {}{suffix}",
        patch.form,
        debt::patch_what(patch.code),
        patch.target
    )
}

pub fn patch_diagnostics(
    scans: &[&FileScan],
    approved: &BTreeMap<String, String>,
    facts: &[Fact],
) -> Vec<Diagnostic> {
    let test_code = exempt_test_modules(facts);
    let mut found = Vec::new();
    for scan in scans {
        if approved.contains_key(&scan.path) {
            continue;
        }
        let owner = crate::model::parent_of(&scan.path);
        for patch in &scan.patches {
            if patch.code == Code::FirstPartyPatch && names_test_code(&patch.target, &test_code) {
                continue;
            }
            found.push(Diagnostic {
                path: scan.path.clone(),
                line: patch.line,
                code: patch.code,
                message: patch_message(patch),
                hints: debt::patch_hints(patch.code, patch.imported),
                debt: Some(DebtKey {
                    owner: owner.to_string(),
                    key: debt::file_key(
                        owner,
                        &scan.path,
                        &format!("{} {}", patch.form, patch.target),
                    ),
                }),
            });
        }
    }
    found
}

const GOVERNED_ROLES: &[&str] = &[
    "application",
    "standalone",
    "templates",
    "tooling",
    "frontend",
];

pub fn in_ambient_scope(path: &str, manifests: &BTreeMap<String, Manifest>) -> bool {
    let Some(root) = manifests.get("") else {
        return false;
    };
    let top = crate::model::first_component(path);
    GOVERNED_ROLES.iter().any(|r| {
        root.roles
            .get(*r)
            .is_some_and(|vs| vs.iter().any(|v| v == top))
    })
}

fn what_ambient(kind: &str) -> String {
    match kind {
        "environ" => "the environment".to_string(),
        "clock" => "the clock".to_string(),
        "monotonic" => "an interval clock".to_string(),
        "home" => "the home directory".to_string(),
        "cwd" => "the working directory".to_string(),
        "platform" => "the platform".to_string(),
        "pid" => "the process identity".to_string(),
        "random" => "randomness".to_string(),
        "argv" => "the command line".to_string(),
        "filesystem" => "the contents of files".to_string(),
        "sleep" => "a wait".to_string(),
        other => format!("the `{other}` state the repository keeps"),
    }
}

pub fn ambient_diagnostics(
    scans: &[&FileScan],
    manifests: &BTreeMap<String, Manifest>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for scan in scans {
        if !scan.ambient.is_empty() && in_ambient_scope(&scan.path, manifests) {
            let (owner, name) = match scan.path.rsplit_once('/') {
                Some((o, n)) => (o, n),
                None => ("", scan.path.as_str()),
            };
            let allowed = manifests
                .get(owner)
                .map(|m| m.licensed_kinds(name))
                .unwrap_or_default();
            let mode = effective_purity(&scan.path, manifests, false);
            for acq in &scan.ambient {
                if allowed.contains(&acq.kind) {
                    continue;
                }
                let is_os = crate::model::OS_KINDS.contains(&acq.kind.as_str());
                let instead = if is_os {
                    "instead: read it in the composition root and pass the value down; a decision in the middle becomes a pure function of its inputs"
                } else {
                    "instead: take the handle or the config from the composition root as a required parameter or a field of a frozen config; only a root builds it"
                };
                let debt = if mode == "strict" {
                    None
                } else {
                    Some(DebtKey {
                        owner: owner.to_string(),
                        key: debt::file_key(
                            owner,
                            &scan.path,
                            &format!("{} {}", acq.kind, acq.target),
                        ),
                    })
                };
                found.push(Diagnostic {
                    path: scan.path.clone(),
                    line: acq.line,
                    code: Code::AmbientRead,
                    message: format!(
                        "reads {} (`{}`) outside a composition root",
                        what_ambient(&acq.kind),
                        acq.target
                    ),
                    hints: vec![
                        "why: code that reads the world itself cannot be tested by handing it a value, and it answers differently on another machine or at another time; the world is read once, in the process's composition root, and passed down".to_string(),
                        instead.to_string(),
                        "see: docs/conventions/python-conventions.md#composition-roots-and-required-dependencies; a file is declared a root under [roots] in its directory's meizel.toml, and only if it is one".to_string(),
                    ],
                    debt,
                });
            }
        }
        // legal_calls_recorded
        let owner = crate::model::parent_of(&scan.path);
        if let Some(m) = manifests.get(owner)
            && !m.debt.is_empty()
            && let Some(rows) = m.debt.get(&Code::ImpureCall)
        {
            let kept: FxHashSet<String> = unlicensed(manifests, scan)
                .into_iter()
                .map(|i| i.key)
                .collect();
            for item in &scan.purity {
                let key = debt::file_key(owner, &scan.path, &item.key);
                if item.code == Code::ImpureCall
                    && !kept.contains(&item.key)
                    && rows.contains_key(&key)
                {
                    found.push(Diagnostic::with_hints(
                        m.path(),
                        m.debt_line(Code::ImpureCall, &key),
                        Code::LegalReadRecorded,
                        format!(
                            "[roots] licenses `{}` in {}, and the entry records that call as debt",
                            item.key,
                            crate::model::py_repr(&scan.path)
                        ),
                        vec![
                            "delete the entry: one read cannot be licensed by [roots] and paid for as debt at once; `debt prune` drops it, and this is a counting correction, not a repayment".to_string(),
                        ],
                    ));
                }
            }
        }
    }
    found
}

pub fn stale_roots(
    scans: &BTreeMap<String, FileScan>,
    manifests: &BTreeMap<String, Manifest>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (dir, m) in manifests {
        for (name, root) in &m.roots {
            let path = if dir.is_empty() {
                name.clone()
            } else {
                format!("{dir}/{name}")
            };
            let Some(scan) = scans.get(&path) else {
                continue;
            };
            let mut acquired: FxHashSet<String> =
                scan.ambient.iter().map(|a| a.kind.clone()).collect();
            for item in &scan.purity {
                let reads = item_reads(scan.language, item);
                for k in reads.door {
                    acquired.insert(k.to_string());
                }
            }
            for kind in &root.kinds {
                let covered = crate::model::covered_kinds(kind);
                let any_hit = if covered.is_empty() {
                    acquired.contains(kind)
                } else {
                    covered.iter().any(|c| acquired.contains(*c))
                };
                if !any_hit {
                    found.push(Diagnostic::with_hints(
                        m.path(),
                        m.line_of(name),
                        Code::StaleRoot,
                        format!(
                            "[roots] {} declares `{kind}` but the file no longer acquires it",
                            crate::model::py_repr(name)
                        ),
                        vec![
                            "remove the kind from [roots]; a root declares what it reads, not more"
                                .to_string(),
                        ],
                    ));
                }
            }
        }
    }
    found
}

pub fn inert_roots(
    manifests: &BTreeMap<String, Manifest>,
    scans: &BTreeMap<String, FileScan>,
    tracked: &FxHashSet<String>,
    policy: &Policy,
    enabled: &[String],
) -> Vec<(String, String)> {
    let judged_dirs: FxHashSet<&str> = scans.keys().map(|p| crate::model::parent_of(p)).collect();
    let source_dirs: FxHashSet<&str> = tracked
        .iter()
        .filter(|p| crate::model::basename(p) != "meizel.toml")
        .map(|p| crate::model::parent_of(p))
        .collect();
    let ts_scopes = policy.names("typescript", "scopes");
    let reads = enabled
        .iter()
        .map(|fe| {
            if fe == "python" {
                "Python".to_string()
            } else {
                let covered = if ts_scopes.is_empty() {
                    "none declared".to_string()
                } else {
                    ts_scopes.join(", ")
                };
                format!("the files inside [typescript].scopes ({covered})")
            }
        })
        .collect::<Vec<_>>()
        .join(" and ");
    let mut found = Vec::new();
    for (dir, m) in manifests {
        if m.roots.is_empty()
            || judged_dirs.contains(dir.as_str())
            || !source_dirs.contains(dir.as_str())
        {
            continue;
        }
        let mut names: Vec<&str> = m.roots.keys().map(|s| s.as_str()).collect();
        names.sort();
        let names_str = names
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let line = m.roots.keys().map(|n| m.line_of(n)).min().unwrap_or(1);
        let where_ = if dir.is_empty() {
            "the repository root"
        } else {
            dir.as_str()
        };
        let mut repair = "delete the entries".to_string();
        if enabled.iter().any(|e| e == "typescript") {
            repair.push_str(&format!(
                ", or add {where_} to the scopes so the TypeScript it names is read, unless a `.d.ts` declaration is all it names, which no scope can make readable"
            ));
        }
        let mpath = manifest_path(dir);
        found.push((
            mpath.clone(),
            format!(
                "meizel: warning: {mpath}:{line}: [roots] {names_str} exempt nothing: this run reads {reads}; no file directly in {where_} is judged -- {repair}"
            ),
        ));
    }
    found
}

pub fn type_cast_diagnostics(scans: &[&FileScan]) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for scan in scans {
        let owner = crate::model::parent_of(&scan.path);
        let label = if scan.path.ends_with(".py") {
            "typing.cast call"
        } else {
            "TypeScript type assertion"
        };
        for site in &scan.type_casts {
            found.push(Diagnostic {
                path: scan.path.clone(),
                line: site.line,
                code: Code::TypeCast,
                message: format!(
                    "{label} in {} at byte column {}",
                    site.qualname, site.column
                ),
                hints: vec![
                    "why: a type assertion does not validate the value".to_string(),
                    "instead: validate or narrow the value at its boundary".to_string(),
                    "see: meizel/docs/checker/type-cast.md".to_string(),
                ],
                debt: Some(DebtKey {
                    owner: owner.to_string(),
                    key: debt::file_key(owner, &scan.path, &format!("cast {}", site.qualname)),
                }),
            });
        }
    }
    found
}

pub fn any_collaborator_diagnostics(scans: &[&FileScan]) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for scan in scans {
        let owner = crate::model::parent_of(&scan.path);
        let label = if scan.path.ends_with(".py") {
            "typing.Any"
        } else {
            "any"
        };
        for site in &scan.any_collaborators {
            found.push(Diagnostic {
                path: scan.path.clone(),
                line: site.line,
                code: Code::AnyCollaborator,
                message: format!(
                    "{label} {} annotation on {}.{} at byte column {}",
                    site.role, site.qualname, site.slot, site.column
                ),
                hints: vec![
                    "why: an unrestricted Any type disables checking across collaborator boundaries".to_string(),
                    "instead: use a concrete collaborator type, a Protocol, or narrow object/Mapping values with TypeGuard/TypeIs or isinstance (do not use typing.cast, which [type-cast] forbids)".to_string(),
                    "see: meizel/docs/checker/any-collaborator.md".to_string(),
                ],
                debt: Some(DebtKey {
                    owner: owner.to_string(),
                    key: debt::file_key(
                        owner,
                        &scan.path,
                        &format!("any {}.{}", site.qualname, site.slot),
                    ),
                }),
            });
        }
    }
    found
}

pub fn purity_debt(owner: &str, path: &str, key: &str, mode: &str) -> Option<DebtKey> {
    if mode == "strict" {
        None
    } else {
        Some(DebtKey {
            owner: owner.to_string(),
            key: debt::file_key(owner, path, key),
        })
    }
}

pub fn test_purity_mode(scan: &FileScan, manifests: &BTreeMap<String, Manifest>) -> String {
    let own_mode = effective_purity(&scan.path, manifests, true);
    let mut has_target = false;
    let mut has_off = false;
    let mut has_ratchet = false;
    for f in &scan.facts {
        if matches!(
            f.kind,
            FactKind::Import | FactKind::Attribute | FactKind::Patch
        ) && f.dst != scan.path
        {
            has_target = true;
            let tm = effective_purity(&f.dst, manifests, false);
            if tm == "off" {
                has_off = true;
            } else if tm == "ratchet" {
                has_ratchet = true;
            }
        }
    }
    if !has_target {
        return own_mode;
    }
    if has_off {
        return "off".to_string();
    }
    if own_mode == "ratchet" || has_ratchet {
        "ratchet".to_string()
    } else {
        "strict".to_string()
    }
}

pub fn purity_diagnostics(
    all_scans: &[&FileScan],
    judged_scans: &[&FileScan],
    manifests: &BTreeMap<String, Manifest>,
    policy: &Policy,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for scan in judged_scans {
        let owner = crate::model::parent_of(&scan.path);
        let mode = effective_purity(&scan.path, manifests, false);
        let is_test = crate::model::is_test_file(&scan.path);
        if mode == "strict" || mode == "ratchet" {
            let mut seen_edges: FxHashSet<(usize, &str)> = FxHashSet::default();
            for fact in &scan.facts {
                if !matches!(fact.kind, FactKind::Import | FactKind::Attribute)
                    || fact.dst == scan.path
                {
                    continue;
                }
                if effective_purity(&fact.dst, manifests, is_test) == "off"
                    && seen_edges.insert((fact.line, fact.dst.as_str()))
                {
                    found.push(Diagnostic {
                        path: scan.path.clone(),
                        line: fact.line,
                        code: Code::ImpureEdge,
                        message: format!(
                            "{} ({}): {mode} module depends on impure module {}",
                            fact.edge(),
                            fact.detail,
                            fact.dst
                        ),
                        hints: vec![
                            "mark the dependency `strict` or `ratchet`, or move the impure dependency to an adapter outside the strict core".to_string(),
                        ],
                        debt: purity_debt(owner, &scan.path, &fact.dst, &mode),
                    });
                }
            }
            for item in unlicensed(manifests, scan) {
                if item.code == Code::NestedPatchTarget && is_test {
                    continue;
                }
                found.push(Diagnostic {
                    path: scan.path.clone(),
                    line: item.line,
                    code: item.code,
                    message: item.message,
                    hints: vec![item.hint],
                    debt: purity_debt(owner, &scan.path, &item.key, &mode),
                });
            }
        }
        if is_test {
            let tmode = test_purity_mode(scan, manifests);
            if tmode != "off" {
                for item in &scan.purity {
                    if item.code == Code::NestedPatchTarget {
                        found.push(Diagnostic {
                            path: scan.path.clone(),
                            line: item.line,
                            code: item.code,
                            message: item.message.clone(),
                            hints: vec![item.hint.clone()],
                            debt: purity_debt(owner, &scan.path, &item.key, &tmode),
                        });
                    }
                }
            }
        }
    }

    // domain_subset_diagnostics
    let mut by_subset: FxHashMap<(&str, &[String]), BTreeSet<&str>> = FxHashMap::default();
    for scan in all_scans {
        if !crate::model::is_test_file(&scan.path) {
            for u in &scan.enum_subsets {
                by_subset
                    .entry((u.cls_name.as_str(), u.members.as_slice()))
                    .or_default()
                    .insert(scan.path.as_str());
            }
        }
    }
    for scan in judged_scans {
        if crate::model::is_test_file(&scan.path) {
            continue;
        }
        let mode = effective_purity(&scan.path, manifests, false);
        if mode != "strict" && mode != "ratchet" {
            continue;
        }
        let owner = crate::model::parent_of(&scan.path);
        for u in &scan.enum_subsets {
            let count = by_subset
                .get(&(u.cls_name.as_str(), u.members.as_slice()))
                .map(|s| s.len())
                .unwrap_or(0);
            if count >= 2 {
                let key = format!("{}({})", u.cls_name, u.members.join(","));
                found.push(Diagnostic {
                    path: scan.path.clone(),
                    line: u.line,
                    code: Code::DomainSubsetLeak,
                    message: format!(
                        "enum subset `{}.{{{}}}` is branched on across {count} modules",
                        u.cls_name,
                        u.members.join(", ")
                    ),
                    hints: vec![format!(
                        "define a predicate method or `@property def is_...(self) -> bool` on `{}` so the domain concept has one owner",
                        u.cls_name
                    )],
                    debt: purity_debt(owner, &scan.path, &key, &mode),
                });
            }
        }
    }

    // wide_fanout_diagnostics
    let max_uses = policy.policy_int("purity", "max-uses", 8);
    let max_exports = policy.policy_int("purity", "max-exports", 4);
    for (dir, m) in manifests {
        if dir.contains('/')
            && matches!(m.purity_default.as_deref(), Some("strict" | "ratchet"))
            && m.exports.len() > max_exports
        {
            let pd = m.purity_default.as_deref().unwrap();
            found.push(Diagnostic {
                path: m.path(),
                line: m.line_of("exports"),
                code: Code::WideExports,
                message: format!(
                    "exports: {} exports {} children (max {max_exports} in {pd} mode)",
                    where_dir(dir),
                    m.exports.len()
                ),
                hints: vec![
                    "keep the package door narrow by re-exporting through `__init__.py` or splitting subpackages".to_string(),
                ],
                debt: purity_debt(dir, &m.path(), "exports", pd),
            });
        }
        for (child, targets) in &m.uses {
            let child_path = if dir.is_empty() {
                child.clone()
            } else {
                format!("{dir}/{child}")
            };
            let mode = effective_purity(&child_path, manifests, false);
            if (mode == "strict" || mode == "ratchet") && targets.len() > max_uses {
                found.push(Diagnostic {
                    path: m.path(),
                    line: m.line_of(child),
                    code: Code::WideFanout,
                    message: format!(
                        "[uses] {} depends on {} sibling targets (max {max_uses} in {mode} mode)",
                        crate::model::py_repr(child),
                        targets.len()
                    ),
                    hints: vec![
                        "split the module's responsibilities or group lower-level collaborators behind a cohesive subpackage door".to_string(),
                    ],
                    debt: purity_debt(dir, &child_path, "uses", &mode),
                });
            }
        }
    }
    found
}

pub fn stale_exports(
    manifests: &BTreeMap<String, Manifest>,
    projections: &[Projection],
) -> (Vec<Diagnostic>, Vec<(String, String)>) {
    let traversed: FxHashSet<(&str, &str)> = projections
        .iter()
        .flat_map(|p| p.steps.iter().map(|(d, c)| (d.as_str(), c.as_str())))
        .collect();
    let mut found = Vec::new();
    let mut stale = Vec::new();
    for (dir, m) in manifests {
        if !dir.contains('/') {
            continue;
        }
        for child in &m.exports {
            if crate::model::DOOR_FILES.contains(&child.as_str())
                || traversed.contains(&(dir.as_str(), child.as_str()))
            {
                continue;
            }
            let child_path = format!("{dir}/{child}");
            let mode = effective_purity(&child_path, manifests, false);
            if mode != "strict" && mode != "ratchet" {
                continue;
            }
            let debt = purity_debt(dir, &child_path, "exports", &mode);
            found.push(Diagnostic {
                path: m.path(),
                line: m.line_of("exports"),
                code: Code::StaleExport,
                message: format!(
                    "exports: {} is exported by {} but no external fact edge traverses it",
                    crate::model::py_repr(child),
                    where_dir(dir)
                ),
                hints: vec![PRUNE.to_string()],
                debt,
            });
            let recorded = m
                .debt
                .get(&Code::StaleExport)
                .is_some_and(|rows| rows.contains_key(&format!("{child}#exports")));
            if mode == "strict" || !recorded {
                stale.push((dir.clone(), child.clone()));
            }
        }
    }
    (found, stale)
}

pub fn stale_edges(
    manifests: &BTreeMap<String, Manifest>,
    needed: &NeededMap,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (dir, m) in manifests {
        for (cf, targets) in &m.uses {
            for ct in targets {
                if !needed.contains_key(&(dir.clone(), cf.clone(), ct.clone())) {
                    out.push((dir.clone(), cf.clone(), ct.clone()));
                }
            }
        }
    }
    out
}

pub fn stale_sites(
    scans: &BTreeMap<String, FileScan>,
    declared: &FxHashSet<String>,
    forms: Option<&[&str]>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = declared
        .iter()
        .filter(|path| match scans.get(*path) {
            None => true,
            Some(scan) => !scan
                .restricted
                .iter()
                .any(|r| forms.is_none_or(|fs| fs.contains(&r.form.as_str()))),
        })
        .map(|path| {
            let (d, n) = match path.rsplit_once('/') {
                Some((d, n)) => (d.to_string(), n.to_string()),
                None => (String::new(), path.clone()),
            };
            (d, n)
        })
        .collect();
    out.sort();
    out
}

pub fn stale_diagnostics(
    manifests: &BTreeMap<String, Manifest>,
    edges: &[(String, String, String)],
    loads: &[(String, String)],
    externals: &[(String, String)],
    dynamic_attrs: &[(String, String)],
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (dir, cf, ct) in edges {
        let m = &manifests[dir];
        found.push(Diagnostic::with_hints(
            m.path(),
            m.line_of(cf),
            Code::ManifestStaleEdge,
            format!("{cf} -> {ct} is declared but no fact edge needs it"),
            vec![PRUNE.to_string()],
        ));
    }
    for (dir, name) in loads {
        let m = &manifests[dir];
        found.push(Diagnostic::with_hints(
            m.path(),
            m.line_of(name),
            Code::StaleLoad,
            format!(
                "[loads] {} is declared but the file has no dynamic load",
                crate::model::py_repr(name)
            ),
            vec![PRUNE.to_string()],
        ));
    }
    for (dir, name) in externals {
        let m = &manifests[dir];
        found.push(Diagnostic::with_hints(
            m.path(),
            m.line_of(name),
            Code::StaleExternal,
            format!(
                "[external] {} is declared but the file runs no external code",
                crate::model::py_repr(name)
            ),
            vec!["remove the entry".to_string()],
        ));
    }
    for (dir, name) in dynamic_attrs {
        let m = &manifests[dir];
        found.push(Diagnostic::with_hints(
            m.path(),
            m.line_of(name),
            Code::StaleDynamicAttrs,
            format!(
                "[dynamic-attrs] {} is declared but the file has no dynamic attribute name",
                crate::model::py_repr(name)
            ),
            vec!["remove the entry".to_string()],
        ));
    }
    found
}

fn has_purity_debt(manifests: &BTreeMap<String, Manifest>, prefix: &str) -> bool {
    for (owner, m) in manifests {
        for &code in crate::model::PURITY_CODES {
            if let Some(rows) = m.debt.get(&code) {
                for key in rows.keys() {
                    let src = debt::source_of(owner, code, key);
                    if prefix.is_empty() || within(&src, prefix) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn target_has_purity_diag(purity_diags: &[Diagnostic], directory: &str, target: &str) -> bool {
    for d in purity_diags {
        if within(&d.path, target) {
            return true;
        }
        if let Some(ref dk) = d.debt
            && dk.owner == directory
        {
            let src = debt::source_of(directory, d.code, &dk.key);
            if within(&src, target) {
                return true;
            }
        }
    }
    false
}

pub fn paid_ratchet(
    manifests: &BTreeMap<String, Manifest>,
    purity_diags: &[Diagnostic],
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (dir, m) in manifests {
        for (child, level) in &m.purity {
            if level != "ratchet" {
                continue;
            }
            let target = if dir.is_empty() {
                child.clone()
            } else {
                format!("{dir}/{child}")
            };
            if !target_has_purity_diag(purity_diags, dir, &target)
                && !has_purity_debt(manifests, &target)
            {
                found.push(Diagnostic::with_hints(
                    m.path(),
                    m.line_of(child),
                    Code::DebtPaid,
                    format!(
                        "[purity] {} is ratchet but 0 purity violations remain",
                        crate::model::py_repr(child)
                    ),
                    vec!["promote it to `\"strict\"`".to_string()],
                ));
            }
        }
        if m.purity_default.as_deref() == Some("ratchet")
            && !purity_diags
                .iter()
                .any(|d| dir.is_empty() || within(&d.path, dir))
            && !has_purity_debt(manifests, dir)
        {
            found.push(Diagnostic::with_hints(
                m.path(),
                m.line_of("purity"),
                Code::DebtPaid,
                format!(
                    "purity of {} is ratchet but 0 purity violations remain",
                    where_dir(dir)
                ),
                vec!["promote `purity` to `\"strict\"`".to_string()],
            ));
        }
    }
    found
}
