// Project the same snapshot consumption graph onto runner inventories and input closures.
use super::*;
use sha2::{Digest, Sha256};

use crate::cmd_tests::InputClosure;
use crate::scan_cache::ScanCacheContext;

#[path = "test_snapshot_cache.rs"]
mod snapshot_cache;
pub(crate) use snapshot_cache::regular_digests;

#[derive(Clone)]
pub(crate) struct RunnerProfile {
    pub runner: String,
    pub package: String,
    pub config: Option<String>,
    pub files: Vec<String>,
    pub inputs: Vec<String>,
    pub incomplete_reason: Option<String>,
    pub native_reasons: Vec<String>,
    pub aliases: Vec<(String, String)>,
    pub config_sources: Vec<String>,
}

pub(crate) struct PythonSourceInputs {
    pub imports: Vec<String>,
    pub resources: Vec<String>,
    pub unanchored_sites: Vec<(usize, String)>,
}

pub(crate) type PythonClosureGroups = Vec<(Vec<String>, Vec<String>)>;

pub(crate) struct PythonTestInputs {
    pub profiles: Vec<RunnerProfile>,
    pub native_reasons: BTreeMap<String, String>,
    pub forbidden: BTreeMap<String, String>,
    pub closure_groups: PythonClosureGroups,
    pub unbounded: BTreeMap<String, String>,
    pub sources: BTreeMap<String, PythonSourceInputs>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct RunIssue {
    pub code: String,
    pub path: String,
    pub scope: String,
}

pub(crate) struct PreparedRun {
    pub package: String,
    pub config: Option<String>,
    pub tests: BTreeMap<String, Option<String>>,
    pub inputs: BTreeMap<String, InputClosure>,
    pub forbidden: BTreeMap<String, String>,
    pub digests: BTreeMap<String, String>,
    pub lockfiles: BTreeSet<String>,
    pub issues: Vec<RunIssue>,
    pub unanchored_sites: BTreeMap<String, Vec<(usize, String)>>,
}

pub(crate) struct TestQuery {
    pub decision: &'static str,
    pub reason: &'static str,
    pub tests: Vec<String>,
    pub native: BTreeMap<String, String>,
    pub diagnostics: Vec<String>,
    pub full_scopes: Vec<String>,
}

fn pin_kind(profile: &RunnerProfile) -> &'static str {
    if profile.runner == "pytest" {
        "py-pins"
    } else {
        "ts-pins"
    }
}

pub(super) fn profile_node(profile: &RunnerProfile) -> String {
    node(
        "runner",
        &format!(
            "{}:{}:{}",
            profile.runner,
            profile.package,
            profile.config.as_deref().unwrap_or("")
        ),
    )
}

impl Consumption {
    pub(super) fn add_profiles(&mut self, profiles: impl IntoIterator<Item = RunnerProfile>) {
        for profile in profiles {
            let marker = profile_node(&profile);
            self.consumes_bytes(&marker, &profile.config_sources);
            self.consumes(
                &marker,
                profile
                    .inputs
                    .iter()
                    .filter(|path| !profile.config_sources.contains(path)),
            );
            self.consumes(&marker, [node(pin_kind(&profile), &profile.package)]);
            for path in &profile.files {
                self.consumes(path, [&marker]);
            }
            self.profiles.push(profile);
        }
    }

    pub(super) fn attach_runner_inputs(&mut self, start: usize) {
        if self.cwd_inputs.is_empty() {
            return;
        }
        let profiles: Vec<_> = self.profiles[start..]
            .iter()
            .filter(|profile| profile.runner != "pytest")
            .map(|profile| {
                (
                    &profile.package,
                    profile.files.iter().collect::<BTreeSet<_>>(),
                )
            })
            .collect();
        let mut extras = BTreeMap::<String, BTreeSet<String>>::new();
        for (source, relatives) in &self.cwd_inputs {
            let consumers = self.consumers_of(BTreeSet::from([source.clone()]), false);
            let consumers: BTreeSet<_> = consumers.iter().collect();
            for (package, tests) in &profiles {
                let targets: Vec<_> = relatives
                    .iter()
                    .map(|relative| {
                        local_path(package, relative).filter(|path| self.available.contains(path))
                    })
                    .collect();
                for &test in consumers.intersection(tests) {
                    if targets.iter().any(Option::is_none) {
                        self.opaque
                            .entry(test.clone())
                            .or_insert_with(|| "unresolved-runner-input".into());
                    }
                    extras
                        .entry(test.clone())
                        .or_default()
                        .extend(targets.iter().flatten().cloned());
                }
            }
        }
        for (test, paths) in extras {
            self.consumes_bytes(&test, paths);
        }
    }
}

pub(super) fn inputs(
    dependencies: &BTreeMap<String, BTreeSet<String>>,
    test: &str,
    direct: Option<BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut reached = BTreeSet::from([test.to_owned()]);
    let mut queue = if let Some(direct) = direct {
        reached.extend(direct.iter().cloned());
        VecDeque::from_iter(direct)
    } else {
        VecDeque::from([test.to_owned()])
    };
    while let Some(path) = queue.pop_front() {
        if let Some(children) = dependencies.get(&path) {
            for child in children {
                if reached.insert(child.clone()) {
                    queue.push_back(child.clone());
                }
            }
        }
    }
    reached
}

fn universe_at(tracked: &Universe) -> Result<Universe, String> {
    Universe::from_repo_with_untracked(&tracked.root, true).map_err(|error| error.to_string())
}

fn profile_enabled(profile: &RunnerProfile, languages: &BTreeSet<String>) -> bool {
    languages.contains(if profile.runner == "pytest" {
        "python"
    } else {
        "typescript"
    })
}

fn config_issue(profile: &RunnerProfile) -> Option<(&str, &str)> {
    let reason = profile.incomplete_reason.as_deref()?;
    Some((
        profile
            .config
            .as_deref()
            .unwrap_or_else(|| scope_name(&profile.package)),
        reason,
    ))
}

fn native_reason<'a>(reasons: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    reasons.min_by_key(|reason| (*reason != "native-path", *reason))
}

pub(crate) fn query_runner_tests(
    tracked: &Universe,
    changed: &[String],
    language: &str,
    base_ref: Option<&str>,
    listing: bool,
    cache: &ScanCacheContext,
) -> Result<TestQuery, String> {
    if !listing && changed.is_empty() {
        return Ok(TestQuery {
            decision: "SKIP",
            reason: "no-changes",
            tests: Vec::new(),
            native: BTreeMap::new(),
            diagnostics: Vec::new(),
            full_scopes: Vec::new(),
        });
    }
    let universe = universe_at(tracked)?;
    let mut query = GraphQuery::impact(changed, language, base_ref, cache);
    query.include_tests = true;
    let (mut graph, head, languages) = dependency_graph(tracked, &universe, &query)?;
    let mut tests = BTreeSet::new();
    let mut listed = BTreeSet::new();
    for profile in head
        .profiles
        .iter()
        .filter(|p| profile_enabled(p, &languages))
    {
        tests.extend(profile.files.iter().cloned());
        if listing {
            listed.insert(profile_node(profile));
            listed.extend(profile.files.iter().cloned());
        }
        if let Some((path, code)) = config_issue(profile) {
            graph.problem(path, code, &profile.package);
        }
    }
    let (affected, scopes, global_change, diagnostics) =
        affected_paths(&mut graph, changed, listed, !listing);
    // Dynamic imports already consume every admitted input in their package scope.
    let opaque = if listing {
        BTreeSet::new()
    } else {
        graph.consumers_of(
            head.opaque
                .iter()
                .filter(|(_, reason)| !reason.starts_with("dynamic-import:"))
                .map(|(path, _)| path.clone())
                .collect(),
            false,
        )
    };
    let mut sources = BTreeMap::<&str, Vec<&str>>::new();
    for (source, reasons) in &head.native_source {
        if let Some(reason) = reasons.first() {
            sources.entry(reason).or_default().push(source);
        }
    }
    let mut inherited = BTreeMap::<&str, &str>::new();
    for (reason, mut pending) in sources {
        while let Some(path) = pending.pop() {
            if inherited.contains_key(path) {
                continue;
            }
            inherited.insert(path, reason);
            pending.extend(
                graph
                    .reverse
                    .get(path)
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            );
        }
    }
    let mut native = BTreeMap::new();
    let mut selected = Vec::new();
    for test in tests {
        let reason = native_reason(
            head.native_reasons
                .get(&test)
                .into_iter()
                .flatten()
                .map(String::as_str)
                .chain(inherited.get(test.as_str()).copied()),
        );
        if let Some(reason) = reason {
            native.insert(test.clone(), reason.to_owned());
        }
        if listing
            || global_change
            || affected.contains(&test)
            || head.pytest_unbounded.contains_key(&test)
            || opaque.contains(&test)
        {
            selected.push(test);
        }
    }
    let decision = if scopes.is_empty() {
        "SELECTED"
    } else {
        "FULL"
    };
    let reason = if !scopes.is_empty() {
        "incomplete-dependencies"
    } else if selected.is_empty() {
        "no-affected-tests"
    } else {
        "affected"
    };
    Ok(TestQuery {
        decision,
        reason,
        tests: selected,
        native,
        diagnostics: diagnostics
            .iter()
            .map(|issue| format!("{}: {}", issue.path, issue.code))
            .collect(),
        full_scopes: scopes,
    })
}

fn scope_name(name: &str) -> &str {
    if name.is_empty() { "." } else { name }
}

fn issue(code: &str, path: &str, package: &str) -> RunIssue {
    RunIssue {
        code: code.to_owned(),
        path: path.to_owned(),
        scope: scope_name(package).to_owned(),
    }
}

struct SelectedProfiles<'a> {
    profiles: Vec<&'a RunnerProfile>,
    package: &'a str,
    config: Option<String>,
    problem: Option<&'static str>,
}

fn select_profiles<'a>(
    profiles: &'a [RunnerProfile],
    runner: &str,
    package: Option<&'a str>,
    config: Option<&str>,
) -> SelectedProfiles<'a> {
    let candidates: Vec<_> = profiles
        .iter()
        .filter(|profile| profile.runner == runner)
        .collect();
    let packages: BTreeSet<_> = candidates
        .iter()
        .map(|profile| profile.package.as_str())
        .collect();
    if package.is_none() && packages.len() > 1 {
        return SelectedProfiles {
            profiles: candidates,
            package: "",
            config: None,
            problem: Some("ambiguous-package"),
        };
    }
    let package = package.or_else(|| packages.first().copied()).unwrap_or("");
    let mut profiles: Vec<_> = candidates
        .into_iter()
        .filter(|profile| profile.package == package)
        .collect();
    if let Some(explicit) = config {
        let config = local_path(package, explicit);
        profiles.retain(|profile| profile.config == config && config.is_some());
        let problem = (profiles.len() != 1).then_some("unknown-runner-config");
        return SelectedProfiles {
            profiles,
            package,
            config,
            problem,
        };
    }
    if profiles.len() > 1 {
        let standard: Vec<_> = profiles
            .iter()
            .copied()
            .filter(|profile| {
                profile.config.as_deref().is_some_and(|path| {
                    let name = basename(path);
                    name.starts_with("vitest.config.") || name.starts_with("vite.config.")
                })
            })
            .collect();
        if standard.len() != 1 {
            return SelectedProfiles {
                profiles,
                package,
                config: None,
                problem: Some("ambiguous-runner-config"),
            };
        }
        profiles = standard;
    }
    let config = profiles.first().and_then(|profile| profile.config.clone());
    SelectedProfiles {
        profiles,
        package,
        config,
        problem: None,
    }
}

fn run_closures(
    graph: &Consumption,
    profiles: &[&RunnerProfile],
    digests: &BTreeMap<String, String>,
) -> (
    BTreeMap<String, Option<String>>,
    BTreeMap<String, InputClosure>,
) {
    let forward = graph.forward();
    let mut tests = BTreeMap::new();
    let mut closures = BTreeMap::new();
    let pins: BTreeSet<_> = digests
        .keys()
        .filter(|path| {
            graph.global_files.contains(*path)
                || graph
                    .global_prefixes
                    .iter()
                    .any(|prefix| path.starts_with(prefix))
        })
        .cloned()
        .collect();
    for profile in profiles {
        for test in &profile.files {
            let mut direct: BTreeSet<_> = forward
                .get(test)
                .into_iter()
                .flatten()
                .filter(|path| !path.starts_with("\0runner:"))
                .cloned()
                .collect();
            direct.insert(profile_node(profile));
            let paths = inputs(&forward, test, Some(direct));
            let mut reasons: BTreeSet<_> = profile.native_reasons.iter().cloned().collect();
            if let Some(direct) = graph.native_reasons.get(test) {
                if profile.runner == "pytest" {
                    reasons.extend(direct.iter().cloned());
                } else if direct.contains("native-path") {
                    reasons.insert("native-path".to_owned());
                }
            }
            reasons.extend(
                paths
                    .iter()
                    .filter_map(|path| graph.native_source.get(path))
                    .flatten()
                    .cloned(),
            );
            if tests.contains_key(test) {
                reasons.insert("overlapping-runner-profiles".into());
            }
            let unbounded = if profile.runner == "pytest" {
                graph.pytest_unbounded.get(test)
            } else {
                graph
                    .opaque
                    .get(test)
                    .or_else(|| paths.iter().filter_map(|path| graph.opaque.get(path)).min())
            }
            .cloned();
            let files = paths
                .into_iter()
                .map(|path| match path.strip_prefix("\0bytes:") {
                    Some(file) => file.to_owned(),
                    None => path,
                })
                .filter(|path| digests.contains_key(path))
                .chain(pins.iter().cloned())
                .collect();
            tests.insert(
                test.clone(),
                native_reason(reasons.iter().map(String::as_str)).map(str::to_owned),
            );
            closures.insert(
                test.clone(),
                InputClosure {
                    files: std::sync::Arc::new(files),
                    unbounded,
                },
            );
        }
    }
    (tests, closures)
}

pub(super) fn hash_snapshot(
    snapshot: &Snapshot<'_>,
    cache: &ScanCacheContext,
) -> Result<BTreeMap<String, String>, String> {
    let universe = snapshot.universe;
    let mut digests =
        snapshot_cache::regular_digests(&universe.root, &universe.files_sorted, cache)?;
    for path in &snapshot.directory_links {
        let target = std::fs::read_link(universe.root.join(path))
            .map_err(|_| format!("{path}: cannot read snapshot input"))?;
        let token = format!(
            "link:{:x}",
            Sha256::digest(target.as_os_str().as_encoded_bytes())
        );
        digests.insert((*path).to_owned(), token);
    }
    Ok(digests)
}

pub(crate) fn snapshot_digests(
    tracked: &Universe,
    cache: &ScanCacheContext,
) -> Result<BTreeMap<String, String>, String> {
    let universe = universe_at(tracked)?;
    hash_snapshot(&Snapshot::new(&universe, tracked, false), cache)
}

pub(crate) fn prepare_run(
    tracked: &Universe,
    runner: &str,
    package: Option<&str>,
    config: Option<&str>,
    cache: &ScanCacheContext,
) -> Result<PreparedRun, String> {
    let package = package.map(|value| if value == "." { "" } else { value });
    let universe = universe_at(tracked)?;
    let snapshot = Snapshot::new(&universe, tracked, false);
    let digests = hash_snapshot(&snapshot, cache)?;
    let query = GraphQuery {
        changed: &[],
        language: if runner == "pytest" {
            "python"
        } else {
            "typescript"
        },
        base_ref: None,
        include_tests: true,
        package,
        config,
        cache,
        digests: Some(&digests),
    };
    let (graph, _, _) = dependency_graph(tracked, &universe, &query)?;
    let selection = select_profiles(&graph.profiles, runner, package, config);
    let package = selection.package;
    let requested = selection
        .profiles
        .iter()
        .flat_map(|profile| profile.files.iter().cloned().chain([profile_node(profile)]))
        .collect();
    let mut issues = BTreeSet::new();
    for (problem, scopes) in graph.relevant_problems(requested, true) {
        for scope in scopes {
            issues.insert(issue(&problem.code, &problem.path, &scope));
        }
    }
    if let Some(code) = selection.problem {
        issues.insert(issue(
            code,
            selection.config.as_deref().unwrap_or("."),
            package,
        ));
    }
    if selection.profiles.is_empty() && !package.is_empty() && selection.problem.is_none() {
        issues.insert(issue("unknown-package", ".", package));
    }
    for profile in &selection.profiles {
        if let Some(reason) = &profile.incomplete_reason {
            issues.insert(issue(
                reason,
                profile.config.as_deref().unwrap_or("."),
                &profile.package,
            ));
        }
    }
    let (tests, inputs) = run_closures(&graph, &selection.profiles, &digests);
    if tests
        .keys()
        .chain(&graph.available)
        .any(|path| !digests.contains_key(path))
    {
        issues.insert(issue("incomplete-snapshot", ".", package));
    }
    let pin = node(
        if runner == "pytest" {
            "py-pins"
        } else {
            "ts-pins"
        },
        package,
    );
    let lockfiles = inputs_from_pin(&graph, &pin);
    Ok(PreparedRun {
        package: scope_name(package).into(),
        config: selection.config,
        forbidden: graph
            .forbidden
            .into_iter()
            .filter(|(path, _)| tests.contains_key(path))
            .collect(),
        tests,
        inputs,
        digests,
        lockfiles,
        issues: issues.into_iter().collect(),
        unanchored_sites: graph.unanchored_sites,
    })
}

fn inputs_from_pin(graph: &Consumption, pin: &str) -> BTreeSet<String> {
    inputs(&graph.forward(), pin, None)
        .iter()
        .filter_map(|dependency| graph.lockfiles.get(dependency))
        .flatten()
        .cloned()
        .collect()
}
