// File consumption is indexed in reverse so one traversal can cross package and language edges.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::cmd_query::python_reverse_edges;
use crate::model::parent_of;
use crate::policy::{Policy, parse_policy_text};
use crate::ts_config::is_project;
use crate::ts_scanner::{discover_typescript_tests, scan_dependencies};
use crate::ts_workspace::package_name;
use crate::universe::{Universe, path_glob};

#[path = "test_runner_queries.rs"]
mod runner_queries;
pub(crate) use runner_queries::{
    PreparedRun, PythonSourceInputs, PythonTestInputs, RunnerProfile, TestQuery, prepare_run,
    query_runner_tests, snapshot_digests,
};

struct GraphQuery<'a> {
    changed: &'a [String],
    language: &'a str,
    base_ref: Option<&'a str>,
    include_tests: bool,
    package: Option<&'a str>,
    config: Option<&'a str>,
}

impl<'a> GraphQuery<'a> {
    fn impact(changed: &'a [String], language: &'a str, base_ref: Option<&'a str>) -> Self {
        Self {
            changed,
            language,
            base_ref,
            include_tests: false,
            package: None,
            config: None,
        }
    }
}

const POLICY: &str = "meizel.policy.toml";
const SOURCE_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const TS_LOCKS: &[&str] = &["pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json"];
const PY_PINS: &[&str] = &[
    "pyproject.toml",
    "pytest.ini",
    "uv.lock",
    "setup.cfg",
    "setup.py",
    ".python-version",
];
const TS_DEPENDENCIES: &[&str] = &[
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
];
const NODE_BUILTINS: &str = "assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib";

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Issue {
    path: String,
    code: String,
}

#[derive(Serialize)]
pub(crate) struct ImpactedFiles {
    pub decision: &'static str,
    pub reason: &'static str,
    pub files: Vec<String>,
    projects: Vec<String>,
    diagnostics: Vec<Issue>,
    full_scopes: Vec<String>,
}

struct Snapshot<'a> {
    universe: &'a Universe,
    tracked: BTreeSet<&'a str>,
    unavailable: BTreeSet<&'a str>,
    directory_links: BTreeSet<&'a str>,
    base: bool,
}

impl<'a> Snapshot<'a> {
    fn new(universe: &'a Universe, tracked: &'a Universe, base: bool) -> Self {
        let names = |universe: &'a Universe| {
            universe
                .raw_ls_files
                .split(|b| *b == 0)
                .filter(|name| !name.is_empty())
                .filter_map(|name| std::str::from_utf8(name).ok())
        };
        let absent: BTreeSet<_> = names(universe)
            .filter(|name| !universe.files.contains(*name))
            .collect();
        let directory_links = admitted_directory_links(universe, &absent);
        Self {
            universe,
            tracked: names(tracked)
                .filter(|name| universe.files.contains(*name))
                .collect(),
            unavailable: absent
                .difference(&directory_links)
                .copied()
                .filter(|name| {
                    if base {
                        return true;
                    }
                    let path = universe.root.join(name);
                    let exists = std::fs::symlink_metadata(&path).map_or_else(
                        |error| error.kind() != std::io::ErrorKind::NotFound,
                        |_| true,
                    );
                    exists
                        || path
                            .ancestors()
                            .take_while(|ancestor| *ancestor != universe.root)
                            .any(|ancestor| {
                                std::fs::symlink_metadata(ancestor)
                                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
                            })
                })
                .collect(),
            directory_links,
            base,
        }
    }

    fn policy(&self) -> (Policy, bool) {
        if !self.universe.files.contains(POLICY) {
            return (Policy::default(), false);
        }
        let Ok(text) = self.universe.load_text(POLICY) else {
            return (Policy::default(), true);
        };
        let (policy, problems) = parse_policy_text(&text);
        let invalid = if self.base && !problems.is_empty() {
            !crate::cmd_policy::parse_policy_full(&text, true)
                .1
                .is_empty()
        } else {
            !problems.is_empty()
        };
        (policy, invalid)
    }
}

fn admitted_directory_links<'a>(
    universe: &Universe,
    candidates: &BTreeSet<&'a str>,
) -> BTreeSet<&'a str> {
    if candidates.is_empty() {
        return BTreeSet::new();
    }
    let Ok(index) = universe.run_git(&["ls-files", "--stage", "-z"]) else {
        return BTreeSet::new();
    };
    let root = std::fs::canonicalize(&universe.root).unwrap_or_else(|_| universe.root.clone());
    index
        .split(|byte| *byte == 0)
        .filter_map(|record| {
            let (meta, path) = std::str::from_utf8(record).ok()?.split_once('\t')?;
            if !meta.starts_with("120000 ") || !meta.ends_with(" 0") {
                return None;
            }
            let candidate = candidates.get(path)?;
            let link = universe.root.join(candidate);
            if !link.is_symlink() {
                return None;
            }
            let target = std::fs::canonicalize(link).ok()?;
            let rel = target.strip_prefix(&root).ok()?.to_str()?;
            universe.dirs.contains(rel).then_some(*candidate)
        })
        .collect()
}

#[derive(Default)]
struct Consumption {
    reverse: BTreeMap<String, BTreeSet<String>>,
    problems: BTreeMap<Issue, BTreeSet<String>>,
    output: BTreeMap<String, &'static str>,
    profiles: Vec<runner_queries::RunnerProfile>,
    native_reasons: BTreeMap<String, BTreeSet<String>>,
    forbidden: BTreeMap<String, String>,
    native_source: BTreeMap<String, BTreeSet<String>>,
    opaque: BTreeMap<String, String>,
    pytest_unbounded: BTreeMap<String, String>,
    unanchored_sites: BTreeMap<String, Vec<(usize, String)>>,
    cwd_inputs: BTreeMap<String, Vec<String>>,
    lockfiles: BTreeMap<String, BTreeSet<String>>,
    projects: BTreeSet<String>,
    execution_roots: BTreeSet<String>,
    contract_paths: BTreeSet<(String, bool)>,
    available: BTreeSet<String>,
    global_files: BTreeSet<String>,
    global_prefixes: BTreeSet<String>,
}

impl Consumption {
    fn consumes(&mut self, consumer: &str, inputs: impl IntoIterator<Item = impl AsRef<str>>) {
        for input in inputs {
            let input = input.as_ref();
            if input != consumer {
                self.reverse
                    .entry(input.to_owned())
                    .or_default()
                    .insert(consumer.to_owned());
            }
        }
    }

    fn consumes_bytes(
        &mut self,
        consumer: &str,
        inputs: impl IntoIterator<Item = impl AsRef<str>>,
    ) {
        // Reading a file's bytes does not execute the file or follow its dependencies.
        self.consumes(
            consumer,
            inputs.into_iter().map(|path| node("bytes", path.as_ref())),
        );
    }

    fn problem(&mut self, path: &str, code: &str, scope: &str) {
        self.problems
            .entry(Issue {
                path: path.to_owned(),
                code: code.to_owned(),
            })
            .or_default()
            .insert(scope.to_owned());
    }

    fn forward(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut forward: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (path, consumers) in &self.reverse {
            for consumer in consumers {
                forward
                    .entry(consumer.clone())
                    .or_default()
                    .insert(path.clone());
            }
        }
        forward
    }

    fn reachable(&self, seeds: BTreeSet<String>) -> BTreeSet<String> {
        let mut reached: BTreeSet<_> = seeds
            .iter()
            .map(|path| node("bytes", path))
            .filter(|path| self.reverse.contains_key(path))
            .collect();
        reached.extend(seeds);
        let mut pending: VecDeque<_> = reached.iter().cloned().collect();
        while let Some(path) = pending.pop_front() {
            if let Some(consumers) = self.reverse.get(&path) {
                for consumer in consumers {
                    if reached.insert(consumer.clone()) {
                        pending.push_back(consumer.clone());
                    }
                }
            }
        }
        reached
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn within(path: &str, directory: &str) -> bool {
    directory.is_empty()
        || path == directory
        || path
            .strip_prefix(directory)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn owner<'a>(path: &str, roots: &'a BTreeSet<String>) -> &'a str {
    roots
        .iter()
        .filter(|root| within(path, root))
        .max_by_key(|root| root.len())
        .map_or("", String::as_str)
}

fn node(kind: &str, path: &str) -> String {
    // NUL cannot occur in a Git path.
    format!("\0{kind}:{path}")
}

fn file(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

fn local_path(directory: &str, target: &str) -> Option<String> {
    if target.starts_with('/') || target.contains('\\') {
        return None;
    }
    let path = file(directory, target);
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn requirements(path: &str) -> bool {
    basename(path).starts_with("requirements") && path.ends_with(".txt")
}

fn workspace_patterns(path: &str, patterns: &[String]) -> bool {
    patterns.iter().fold(false, |selected, pattern| {
        let bare = pattern.strip_prefix('!').unwrap_or(pattern);
        let bare = bare
            .strip_prefix("./")
            .unwrap_or(bare)
            .trim_end_matches('/');
        if path_glob(bare).is_ok_and(|glob| glob.is_match(path)) {
            !pattern.starts_with('!')
        } else {
            selected
        }
    })
}

fn pnpm_members(text: &str) -> Result<Vec<String>, ()> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let Some(remainder) = line.strip_prefix("packages:") else {
            continue;
        };
        let trim = |entry: &str| entry.split('#').next().unwrap_or("").trim().to_owned();
        let remainder = trim(remainder);
        if !remainder.is_empty() {
            let inline = remainder
                .strip_prefix('[')
                .and_then(|list| list.strip_suffix(']'))
                .ok_or(())?;
            return Ok(inline
                .split(',')
                .map(str::trim)
                .filter(|word| !word.is_empty())
                .map(|word| word.trim_matches(['\'', '"']).to_owned())
                .collect());
        }
        let mut patterns = Vec::new();
        for line in lines {
            let entry = trim(line);
            if entry.is_empty() {
                continue;
            }
            if let Some(part) = entry.strip_prefix("- ") {
                patterns.push(part.trim().trim_matches(['\'', '"']).to_owned());
            } else if line.starts_with(char::is_whitespace) {
                return Err(());
            } else {
                break;
            }
        }
        return Ok(patterns);
    }
    Ok(vec!["**".into()])
}

fn pnpm_importers(text: &str) -> BTreeSet<String> {
    let mut in_importers = false;
    let mut importers = BTreeSet::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            in_importers = line.starts_with("importers:");
        } else if in_importers
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && let Some((name, _)) = line.trim().split_once(':')
        {
            importers.insert(name.trim_matches(['\'', '"']).to_owned());
        }
    }
    importers
}

fn pnpm_patches(text: &str) -> BTreeSet<String> {
    let mut in_patches = false;
    let mut patches = BTreeSet::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            in_patches = line.starts_with("patchedDependencies:");
        } else if in_patches
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && let Some((_, value)) = line.trim().split_once(':')
        {
            let path = value
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(['\'', '"']);
            if !path.is_empty() {
                patches.insert(path.to_owned());
            }
        }
    }
    patches
}

#[derive(Default)]
struct TypeScriptLayout {
    packages: BTreeMap<String, serde_json::Map<String, Value>>,
    providers: BTreeMap<String, BTreeSet<String>>,
    installs: BTreeMap<String, BTreeSet<String>>,
    patches: BTreeMap<String, BTreeSet<String>>,
    workspaces: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    roots: BTreeSet<String>,
}

impl TypeScriptLayout {
    fn dependencies(&self, package: &str) -> BTreeMap<String, &Value> {
        TS_DEPENDENCIES
            .iter()
            .filter_map(|kind| self.packages.get(package)?.get(*kind)?.as_object())
            .flat_map(|section| section.iter().map(|(key, value)| (key.clone(), value)))
            .collect()
    }

    fn installations(&self, owner: &str) -> BTreeSet<String> {
        self.workspaces
            .iter()
            .filter(|(root, manifests)| {
                within(owner, root)
                    && (owner == *root
                        || manifests.values().any(|patterns| {
                            let relative = &owner[root.len() + usize::from(!root.is_empty())..];
                            workspace_patterns(relative, patterns)
                        }))
            })
            .map(|(root, _)| root.clone())
            .collect()
    }
}

fn typescript_layout(
    universe: &Universe,
    graph: &mut Consumption,
    policy: &Policy,
) -> TypeScriptLayout {
    let mut layout = TypeScriptLayout::default();
    let explicit: BTreeSet<_> = policy
        .names("typescript", "package-dir")
        .into_iter()
        .map(|path| {
            let path = path
                .strip_prefix("./")
                .unwrap_or(&path)
                .trim_end_matches('/');
            if path == "." {
                String::new()
            } else {
                path.to_owned()
            }
        })
        .collect();
    let mut project_roots = BTreeSet::new();
    for path in &universe.files_sorted {
        let name = basename(path);
        let root = parent_of(path);
        let read = || universe.load_text(path).map_err(|_| ());
        let parsed = match name {
            "package.json" => (|| {
                let manifest = serde_json::from_str::<Value>(&read()?).map_err(|_| ())?;
                let manifest = manifest.as_object().ok_or(())?.clone();
                if let Some(name) = manifest.get("name").and_then(Value::as_str)
                    && (explicit.is_empty() || explicit.contains(root))
                {
                    layout
                        .providers
                        .entry(name.to_owned())
                        .or_default()
                        .insert(root.to_owned());
                }
                if let Some(workspaces) = manifest.get("workspaces") {
                    let patterns = if workspaces.is_object() {
                        workspaces.get("packages")
                    } else {
                        Some(workspaces)
                    };
                    if let Some(patterns) = patterns {
                        let patterns = patterns
                            .as_array()
                            .ok_or(())?
                            .iter()
                            .map(|part| part.as_str().map(str::to_owned).ok_or(()))
                            .collect::<Result<Vec<_>, _>>()?;
                        layout
                            .workspaces
                            .entry(root.to_owned())
                            .or_default()
                            .insert(path.clone(), patterns);
                    }
                }
                if let Some(patches) = manifest
                    .get("pnpm")
                    .and_then(|pnpm| pnpm.get("patchedDependencies"))
                    .and_then(Value::as_object)
                {
                    layout.patches.entry(root.to_owned()).or_default().extend(
                        patches
                            .values()
                            .filter_map(Value::as_str)
                            .map(str::to_owned),
                    );
                }
                layout.packages.insert(root.to_owned(), manifest);
                Ok(())
            })(),
            "pnpm-workspace.yaml" => read().and_then(|text| {
                let members = pnpm_members(&text)?;
                layout
                    .workspaces
                    .entry(root.to_owned())
                    .or_default()
                    .insert(path.clone(), members);
                layout
                    .patches
                    .entry(root.to_owned())
                    .or_default()
                    .extend(pnpm_patches(&text));
                Ok(())
            }),
            _ => {
                if TS_LOCKS.contains(&name) {
                    layout.roots.insert(root.to_owned());
                } else if is_project(path) {
                    project_roots.insert(root.to_owned());
                }
                Ok(())
            }
        };
        if parsed.is_err() {
            graph.problem(path, "invalid-typescript-layout", root);
        }
    }
    for (root, manifests) in &layout.workspaces {
        layout.roots.insert(root.clone());
        for (path, patterns) in manifests {
            if patterns.iter().any(|pattern| {
                pattern.is_empty()
                    || pattern.starts_with('/')
                    || pattern.contains(['[', ']', '{', '}', '\\'])
            }) {
                graph.problem(path, "invalid-typescript-layout", root);
            }
        }
    }
    for (root, manifest) in &layout.packages {
        if root.is_empty()
            || explicit.contains(root)
            || !layout.installations(root).is_empty()
            || project_roots.iter().any(|project| within(project, root))
            || ["scripts", "main", "exports", "types"]
                .iter()
                .chain(TS_DEPENDENCIES)
                .any(|key| manifest.contains_key(*key))
        {
            layout.roots.insert(root.clone());
        }
    }
    let mut project_roots: Vec<_> = project_roots.into_iter().collect();
    project_roots.sort_by_key(String::len);
    for root in project_roots {
        if !layout.roots.iter().any(|package| within(&root, package)) {
            layout.roots.insert(root);
        }
    }
    for root in layout.workspaces.keys() {
        for lock in TS_LOCKS {
            let path = file(root, lock);
            if !universe.files.contains(&path) {
                continue;
            }
            let members = universe.load_text(&path).map_err(|_| ()).and_then(|text| {
                if *lock == "pnpm-lock.yaml" {
                    Ok(pnpm_importers(&text))
                } else {
                    let lock = serde_json::from_str::<Value>(&text).map_err(|_| ())?;
                    if !lock.is_object() {
                        return Err(());
                    }
                    Ok(lock
                        .get("packages")
                        .and_then(Value::as_object)
                        .into_iter()
                        .flat_map(|packages| packages.keys().cloned())
                        .collect())
                }
            });
            if let Ok(members) = members {
                layout.installs.insert(path, members);
            } else {
                graph.problem(&path, "invalid-typescript-layout", root);
            }
        }
    }
    layout
}

fn package_pins(
    graph: &mut Consumption,
    universe: &Universe,
    layout: &TypeScriptLayout,
    owner: &str,
) {
    let workspaces = layout.installations(owner);
    let local_locks: BTreeSet<_> = TS_LOCKS
        .iter()
        .map(|lock| file(owner, lock))
        .filter(|path| universe.files.contains(path))
        .collect();
    let mut pins = BTreeSet::from([
        file(owner, "package.json"),
        file(owner, ".npmrc"),
        ".npmrc".to_owned(),
    ]);
    pins.extend(local_locks.iter().cloned());
    for root in &workspaces {
        pins.extend(layout.workspaces[root].keys().cloned());
        for lock in TS_LOCKS {
            let path = file(root, lock);
            if !universe.files.contains(&path) || root == owner {
                continue;
            }
            let relative = &owner[root.len() + usize::from(!root.is_empty())..];
            let verified = layout
                .installs
                .get(&path)
                .is_some_and(|members| members.contains(relative));
            if local_locks.is_empty() || verified {
                if !verified {
                    graph.problem(&path, "unverified-workspace-lock", owner);
                }
                pins.extend([path, file(root, "package.json"), file(root, ".npmrc")]);
            }
        }
    }
    for root in workspaces.iter().map(String::as_str).chain([owner]) {
        if root != owner
            && !local_locks.is_empty()
            && !TS_LOCKS.iter().any(|lock| pins.contains(&file(root, lock)))
        {
            continue;
        }
        for patch in layout.patches.get(root).into_iter().flatten() {
            if let Some(target) =
                local_path(root, patch).filter(|path| universe.files.contains(path))
            {
                pins.insert(target);
            } else {
                graph.problem(
                    &file(root, "package.json"),
                    "invalid-typescript-patch",
                    owner,
                );
            }
        }
    }
    graph.consumes(
        &node("ts-pins", owner),
        pins.iter().filter(|pin| universe.files.contains(*pin)),
    );
    graph
        .lockfiles
        .entry(node("ts-pins", owner))
        .or_default()
        .extend(
            pins.into_iter()
                .filter(|pin| universe.files.contains(pin) && TS_LOCKS.contains(&basename(pin))),
        );
}

fn add_typescript(
    universe: &Universe,
    graph: &mut Consumption,
    policy: &Policy,
    query: &GraphQuery<'_>,
) {
    let layout = typescript_layout(universe, graph, policy);
    let paths = universe.files_ending(SOURCE_EXTENSIONS);
    let scan = scan_dependencies(universe, &paths, policy, query.include_tests);
    if query.include_tests {
        let explicit_configs = query
            .config
            .and_then(|config| {
                let package = query
                    .package
                    .unwrap_or_else(|| owner(config, &layout.roots));
                local_path(if package == "." { "" } else { package }, config)
                    .filter(|target| universe.files.contains(target))
            })
            .into_iter()
            .collect::<Vec<_>>();
        let roots = layout.roots.iter().cloned().collect::<Vec<_>>();
        let catalog = discover_typescript_tests(universe, &roots, &scan, &explicit_configs);
        graph.add_profiles(catalog.profiles.into_iter().map(|profile| {
            runner_queries::RunnerProfile {
                runner: profile.runner.to_string(),
                package: profile.package,
                config: profile.config,
                files: profile.files,
                inputs: profile.inputs,
                incomplete_reason: profile.incomplete_reason.map(str::to_owned),
                native_reasons: profile
                    .native_reasons
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            }
        }));
        for (path, reasons) in catalog.native_reasons {
            graph
                .native_reasons
                .entry(path)
                .or_default()
                .extend(reasons.into_iter().map(str::to_owned));
        }
        for (path, facts) in &scan.runner_facts {
            graph.consumes_bytes(
                path,
                facts
                    .source_inputs
                    .iter()
                    .filter_map(|value| local_path(parent_of(path), value))
                    .filter(|target| universe.files.contains(target)),
            );
            if let Some(reason) = facts.opaque_inputs.iter().min() {
                graph
                    .opaque
                    .entry(path.clone())
                    .or_insert_with(|| (*reason).to_owned());
            }
            graph.native_source.entry(path.clone()).or_default().extend(
                facts
                    .native_reasons
                    .iter()
                    .map(|reason| (*reason).to_owned()),
            );
            graph
                .cwd_inputs
                .insert(path.clone(), facts.cwd_inputs.clone());
        }
    }
    let owners: BTreeMap<_, _> = paths
        .iter()
        .map(|path| (path.as_str(), owner(path, &layout.roots)))
        .collect();
    let packages: BTreeSet<_> = layout
        .roots
        .iter()
        .map(String::as_str)
        .chain(owners.values().copied())
        .collect();
    graph
        .execution_roots
        .extend(packages.iter().map(|root| (*root).to_owned()));
    for root in &packages {
        package_pins(graph, universe, &layout, root);
    }
    for (path, package) in &owners {
        graph.output.insert((*path).to_owned(), "typescript");
        graph.consumes(path, [node("ts-pins", package)]);
        graph.consumes_bytes(&node("ts-contents", package), [path]);
    }
    for (path, code) in scan.problems {
        graph.problem(&path, code, owner(&path, &layout.roots));
    }
    for path in universe.files_ending(&[".css"]) {
        add_css(universe, graph, &path, &layout);
    }
    let mut import_providers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (src, facts) in scan.sources {
        let package = owners[src.as_str()];
        if let Some(config) = facts.config {
            graph.consumes(&src, [config]);
        }
        if facts.dynamic {
            graph.problem(&src, "dynamic-import", "");
        }
        for import in facts.imports {
            let clean = crate::ts_scanner::clean_specifier(&import.specifier);
            let name = package_name(clean).unwrap_or("");
            let suffix = &import.specifier[clean.len()..];
            if !matches!(suffix, "" | "?raw" | "?url") {
                graph.problem(&src, "unknown-typescript-loader", "");
            }
            if !import.targets.is_empty() {
                if matches!(suffix, "?raw" | "?url") {
                    graph.consumes_bytes(&src, &import.targets);
                } else {
                    graph.consumes(&src, &import.targets);
                }
                for target in &import.targets {
                    let provider = owner(target, &layout.roots);
                    if provider != package {
                        import_providers
                            .entry(package)
                            .or_default()
                            .insert(provider);
                        graph.consumes(&node("ts-pins", package), [node("ts-pins", provider)]);
                    }
                }
            } else if !NODE_BUILTINS
                .split_ascii_whitespace()
                .any(|builtin| builtin == name)
                && !import.specifier.starts_with("node:")
                && (import.local || layout.providers.contains_key(name))
            {
                let providers = layout.providers.get(name);
                let target = clean
                    .starts_with('.')
                    .then(|| local_path(parent_of(&src), clean))
                    .flatten();
                let scope = providers
                    .filter(|providers| providers.len() == 1)
                    .and_then(BTreeSet::first)
                    .map_or_else(
                        || {
                            target
                                .as_ref()
                                .map_or(package, |path| owner(path, &layout.roots))
                        },
                        String::as_str,
                    );
                graph.problem(&src, "unresolved-typescript-import", package);
                if !scope.is_empty() && scope != package {
                    graph.problem(&src, "unresolved-typescript-import", scope);
                }
                for provider in providers.into_iter().flatten() {
                    graph.consumes(
                        &src,
                        [node("ts-contents", provider), node("ts-pins", provider)],
                    );
                }
            }
        }
    }
    for package in packages {
        for (name, version) in layout.dependencies(package) {
            let mut providers = layout.providers.get(&name).cloned().unwrap_or_default();
            if let Some(target) = version.as_str().and_then(|spec| {
                spec.strip_prefix("file:")
                    .or_else(|| spec.strip_prefix("link:"))
            }) {
                if let Some(target) = local_path(package, target)
                    .filter(|target| layout.packages.contains_key(target))
                {
                    providers = BTreeSet::from([target]);
                } else {
                    graph.problem(
                        &file(package, "package.json"),
                        "invalid-typescript-layout",
                        package,
                    );
                }
            }
            if providers.is_empty()
                && version
                    .as_str()
                    .is_some_and(|specifier| specifier.starts_with("workspace:"))
            {
                graph.problem(
                    &file(package, "package.json"),
                    "invalid-typescript-layout",
                    package,
                );
            }
            for provider in providers
                .iter()
                .filter(|provider| provider.as_str() != package)
            {
                graph.consumes(&node("ts-pins", package), [node("ts-pins", provider)]);
                if !import_providers
                    .get(package)
                    .is_some_and(|inputs| inputs.contains(provider.as_str()))
                {
                    graph.consumes(&node("ts-pins", package), [node("ts-contents", provider)]);
                }
            }
        }
    }
    for (config, project) in scan.projects {
        graph.projects.insert(config.clone());
        let marker = node("project", &config);
        graph.consumes(&marker, project.sources.iter().chain([&config]));
        graph.consumes(
            &marker,
            project
                .references
                .iter()
                .map(|reference| node("project", reference)),
        );
        graph.consumes(&config, project.inputs);
        for source in project
            .sources
            .iter()
            .filter(|source| owners.contains_key(source.as_str()))
        {
            graph.consumes(source, [&config]);
        }
        let package = owner(&config, &layout.roots);
        graph.consumes(&marker, [node("ts-pins", package)]);
        for reference in project.references {
            let target = owner(&reference, &layout.roots);
            if package != target {
                graph.consumes(&node("ts-pins", package), [node("ts-pins", target)]);
            }
        }
    }
}

static CSS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@import\s+["']([^"']+)["']|url\(\s*["']?([^"'\s)]+)"#)
        .expect("CSS import pattern")
});
static CSS_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").expect("CSS comment pattern"));

fn add_css(universe: &Universe, graph: &mut Consumption, path: &str, layout: &TypeScriptLayout) {
    let package = owner(path, &layout.roots);
    let Ok(text) = universe.load_text(path) else {
        graph.problem(path, "invalid-stylesheet", package);
        return;
    };
    for import in CSS_IMPORT.captures_iter(&CSS_COMMENT.replace_all(&text, "")) {
        let Some(spec) = import.get(1).or_else(|| import.get(2)) else {
            continue;
        };
        let spec = spec.as_str();
        if ["data:", "http:", "https:", "//", "#"]
            .iter()
            .any(|prefix| spec.starts_with(prefix))
        {
            continue;
        }
        let clean = spec.split(['?', '#']).next().unwrap_or(spec);
        if let Some(target) =
            local_path(parent_of(path), clean).filter(|name| universe.files.contains(name))
        {
            graph.consumes(path, [target]);
        } else if import.get(2).is_some()
            || clean.starts_with(['.', '/'])
            || package_name(clean).is_some_and(|name| layout.providers.contains_key(name))
        {
            graph.problem(path, "unresolved-stylesheet-input", package);
        }
    }
}

static REQUIREMENT_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(-r|--requirement|-c|--constraint|-e|--editable)(?:\s+|=)(.+)$")
        .expect("requirements include pattern")
});

fn add_requirements(
    universe: &Universe,
    graph: &mut Consumption,
    path: &str,
    root: &str,
    seen: &mut BTreeSet<String>,
) {
    if !seen.insert(path.to_owned()) {
        return;
    }
    let Ok(text) = universe.load_text(path) else {
        graph.problem(path, "invalid-requirements", root);
        return;
    };
    for line in text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let Some(captures) = REQUIREMENT_OPTION.captures(clean) else {
            continue;
        };
        let target = local_path(
            parent_of(path),
            captures[2].trim().trim_matches(['\'', '"']),
        );
        match target {
            Some(target) if universe.files.contains(&target) => {
                graph.consumes(path, [&target]);
                if !matches!(&captures[1], "-e" | "--editable") {
                    add_requirements(universe, graph, &target, root, seen);
                }
            }
            Some(target) if target.is_empty() || universe.dirs.contains(&target) => graph.consumes(
                path,
                [node("py-contents", &target), node("py-pins", &target)],
            ),
            _ => graph.problem(path, "unresolved-requirements-input", root),
        }
    }
}

fn add_uv_workspace(
    universe: &Universe,
    graph: &mut Consumption,
    path: &str,
    roots: &BTreeSet<String>,
) {
    let root = parent_of(path);
    let parsed = (|| {
        let text = universe.load_text(path).map_err(|_| ())?;
        let config = toml::from_str::<toml::Value>(&text).map_err(|_| ())?;
        let Some(workspace) = config
            .get("tool")
            .and_then(|tool| tool.get("uv"))
            .and_then(|uv| uv.get("workspace"))
        else {
            return Ok(());
        };
        let workspace = workspace.as_table().ok_or(())?;
        let patterns = |key| match workspace.get(key) {
            None => Ok(Vec::new()),
            Some(value) => value
                .as_array()
                .ok_or(())?
                .iter()
                .map(|p| p.as_str().map(str::to_owned).ok_or(()))
                .collect(),
        };
        let members = patterns("members")?;
        let excludes = patterns("exclude")?;
        for member in roots
            .iter()
            .filter(|member| member.as_str() != root && within(member, root))
        {
            let relative = &member[root.len() + usize::from(!root.is_empty())..];
            if workspace_patterns(relative, &members) && !workspace_patterns(relative, &excludes) {
                graph.consumes(&node("py-pins", member), [node("py-pins", root)]);
            }
        }
        Ok::<(), ()>(())
    })();
    if parsed.is_err() {
        graph.problem(path, "invalid-python-layout", root);
    }
}

fn add_python(universe: &Universe, graph: &mut Consumption, changed: &[String]) {
    let pins: Vec<_> = universe
        .files_sorted
        .iter()
        .filter(|path| PY_PINS.contains(&basename(path)) || requirements(path))
        .collect();
    let roots: BTreeSet<_> = pins.iter().map(|path| parent_of(path).to_owned()).collect();
    graph.execution_roots.extend(roots.iter().cloned());
    let mut requirements_seen = BTreeSet::new();
    for path in universe.files_ending(&[".py"]) {
        graph.output.insert(path.clone(), "python");
        graph.consumes(&path, [node("py-pins", owner(&path, &roots))]);
        let mut directory = parent_of(&path);
        loop {
            let conf = file(directory, "conftest.py");
            if universe.files.contains(&conf) {
                graph.consumes(&path, [conf]);
            }
            graph.consumes_bytes(&node("py-contents", directory), [&path]);
            if directory.is_empty() {
                break;
            }
            directory = parent_of(directory);
        }
    }
    for path in pins {
        let root = parent_of(path);
        let pin = node("py-pins", root);
        graph.consumes(&pin, [path]);
        if basename(path) == "uv.lock" {
            graph.lockfiles.entry(pin).or_default().insert(path.clone());
        }
        if requirements(path) {
            add_requirements(universe, graph, path, root, &mut requirements_seen);
        } else if path.ends_with("pyproject.toml") {
            add_uv_workspace(universe, graph, path, &roots);
        }
    }
    if let Ok(reverse) = python_reverse_edges(universe, changed) {
        for (path, consumers) in reverse {
            graph.reverse.entry(path).or_default().extend(consumers);
        }
    } else {
        graph.problem(".", "invalid-python-source", "");
    }
}

fn matches(path: &str, declared: &str) -> bool {
    if declared.ends_with('/') {
        path.starts_with(declared)
    } else {
        path == declared
    }
}

fn add_contracts(snapshot: &Snapshot<'_>, graph: &mut Consumption, policy: &Policy) {
    if policy.contract_edges.is_empty() {
        return;
    }
    let forward = graph.forward();
    for (index, edge) in policy.contract_edges.iter().enumerate() {
        let marker = node(
            "contract",
            &format!("{}:{index}", if snapshot.base { "base" } else { "head" }),
        );
        for declared in &edge.inputs {
            graph.contract_paths.insert((declared.clone(), true));
            let inputs: Vec<_> = snapshot
                .universe
                .files_sorted
                .iter()
                .filter(|path| matches(path, declared))
                .collect();
            graph.consumes_bytes(&marker, &inputs);
            graph.consumes(
                &marker,
                inputs
                    .into_iter()
                    .filter_map(|path| forward.get(path))
                    .flatten()
                    .filter(|pin| pin.starts_with("\0py-pins:") || pin.starts_with("\0ts-pins:")),
            );
        }
        for declared in &edge.consumers {
            graph.contract_paths.insert((declared.clone(), false));
            for path in snapshot
                .tracked
                .iter()
                .filter(|path| matches(path, declared))
            {
                graph.consumes(path, [&marker]);
            }
        }
    }
}

fn validate_contracts(graph: &mut Consumption, head: &Snapshot<'_>, base: Option<&Snapshot<'_>>) {
    let snapshots: Vec<_> = [Some(head), base].into_iter().flatten().collect();
    for (path, input) in graph.contract_paths.clone() {
        if snapshots
            .iter()
            .any(|snapshot| snapshot.unavailable.iter().any(|name| matches(name, &path)))
        {
            graph.problem(&path, "unavailable-contract-path", "");
        }
        if !snapshots.iter().any(|snapshot| {
            if input {
                snapshot
                    .universe
                    .files_sorted
                    .iter()
                    .any(|name| matches(name, &path))
            } else {
                snapshot.tracked.iter().any(|name| matches(name, &path))
            }
        }) {
            graph.problem(&path, "missing-contract-path", "");
        }
    }
}

fn record_snapshot(
    snapshot: &Snapshot<'_>,
    graph: &mut Consumption,
    policy: &Policy,
    query: &GraphQuery<'_>,
    languages: &BTreeSet<&str>,
) -> Result<(), String> {
    let universe = snapshot.universe;
    let enabled = policy.enabled_languages()?;
    graph.available.extend(universe.files.iter().cloned());
    graph.available.extend(
        snapshot
            .directory_links
            .iter()
            .map(|path| (*path).to_owned()),
    );
    graph
        .global_files
        .extend(policy.names("test-graph", "global-files"));
    graph
        .global_prefixes
        .extend(policy.names("test-graph", "global-prefixes"));
    if languages.contains("python") && enabled.iter().any(|lang| lang == "python") {
        add_python(universe, graph, query.changed);
        if query.include_tests {
            let inventory = crate::cmd_tests::python_test_inputs(universe, true)?;
            graph.add_profiles(inventory.profiles);
            for (path, facts) in inventory.sources {
                graph.consumes(&path, &facts.imports);
                for resource in &facts.resources {
                    let directory = if resource == "." { "" } else { resource };
                    graph.consumes_bytes(
                        &path,
                        universe
                            .files
                            .iter()
                            .filter(|entry| within(entry, directory)),
                    );
                }
                if !facts.unanchored_sites.is_empty() {
                    graph
                        .unanchored_sites
                        .insert(path.clone(), facts.unanchored_sites);
                }
            }
            graph.forbidden.extend(inventory.forbidden);
            for (test, reason) in inventory.native_reasons {
                graph.native_reasons.entry(test).or_default().insert(reason);
            }
            for (test, closure) in inventory.closures {
                if let Some(reason) = closure.unbounded {
                    graph.pytest_unbounded.insert(test, reason);
                } else {
                    graph.consumes_bytes(&test, closure.files.iter());
                }
            }
        }
    }
    if languages.contains("typescript") && enabled.iter().any(|lang| lang == "typescript") {
        add_typescript(universe, graph, policy, query);
    }
    add_contracts(snapshot, graph, policy);
    for path in snapshot.unavailable.iter().copied().chain(
        snapshot
            .directory_links
            .iter()
            .copied()
            .filter(|path| query.changed.iter().any(|changed| changed == path)),
    ) {
        graph.problem(path, "unavailable-snapshot-path", "");
    }
    Ok(())
}

pub(crate) fn impacted_files(
    tracked: &Universe,
    changed: &[String],
    language: &str,
    base_ref: Option<&str>,
) -> Result<ImpactedFiles, String> {
    if changed.is_empty() {
        return Ok(ImpactedFiles {
            decision: "SKIP",
            reason: "no-changes",
            files: Vec::new(),
            projects: Vec::new(),
            diagnostics: Vec::new(),
            full_scopes: Vec::new(),
        });
    }
    let head_universe = Universe::from_repo_with_untracked(&tracked.root, true)
        .map_err(|error| error.to_string())?;
    let (mut graph, head_graph, selected) = dependency_graph(
        tracked,
        &head_universe,
        &GraphQuery::impact(changed, language, base_ref),
    )?;
    let (mut affected, scopes, global) = affected_paths(&mut graph, changed);
    if global {
        affected.extend(head_graph.output.keys().cloned());
        affected.extend(
            head_graph
                .projects
                .iter()
                .map(|config| node("project", config)),
        );
    }
    let files: Vec<_> = head_graph
        .output
        .into_iter()
        .filter(|(path, lang)| selected.contains(*lang) && affected.contains(path))
        .map(|(path, _)| path)
        .collect();
    let projects: Vec<_> = head_graph
        .projects
        .into_iter()
        .filter(|config| {
            selected.contains("typescript") && affected.contains(&node("project", config))
        })
        .collect();
    let (decision, reason) = if !scopes.is_empty() {
        ("FULL", "incomplete-dependencies")
    } else if files.is_empty() && projects.is_empty() {
        ("SELECTED", "no-affected-files")
    } else {
        ("SELECTED", "affected")
    };
    Ok(ImpactedFiles {
        decision,
        reason,
        files,
        projects,
        full_scopes: scopes,
        diagnostics: graph.problems.into_keys().collect(),
    })
}

fn dependency_graph(
    tracked: &Universe,
    head_universe: &Universe,
    query: &GraphQuery<'_>,
) -> Result<(Consumption, Consumption, BTreeSet<String>), String> {
    let head = Snapshot::new(head_universe, tracked, false);
    let base_tree = query
        .base_ref
        .and_then(|reference| tracked.checkout_worktree(reference).ok());
    let base = base_tree
        .as_ref()
        .map(|tree| Snapshot::new(&tree.universe, &tree.universe, true));
    let mut graph = Consumption {
        global_files: [POLICY, "meizel.toml"].map(str::to_owned).into(),
        global_prefixes: [".github/workflows/", ".github/actions/"]
            .map(str::to_owned)
            .into(),
        ..Consumption::default()
    };
    let (head_policy, head_invalid) = head.policy();
    let (base_policy, base_invalid) = base.as_ref().map(Snapshot::policy).unwrap_or_default();
    if head_invalid || base_invalid {
        graph.problem(POLICY, "invalid-policy", "");
    }
    let head_enabled = head_policy.enabled_languages()?;
    let language = query.language;
    if language != "all" && !head_enabled.iter().any(|enabled| enabled == language) {
        graph.problem(POLICY, "language-disabled", "");
    }
    let languages = if language == "all"
        || !head_policy.contract_edges.is_empty()
        || !base_policy.contract_edges.is_empty()
    {
        BTreeSet::from(["python", "typescript"])
    } else {
        BTreeSet::from([language])
    };
    record_snapshot(&head, &mut graph, &head_policy, query, &languages)?;
    graph.attach_runner_inputs(0);
    let head_graph = Consumption {
        output: graph.output.clone(),
        projects: graph.projects.clone(),
        profiles: graph.profiles.clone(),
        native_reasons: graph.native_reasons.clone(),
        native_source: graph.native_source.clone(),
        opaque: graph.opaque.clone(),
        pytest_unbounded: graph.pytest_unbounded.clone(),
        ..Consumption::default()
    };
    if let Some(base) = &base {
        let old_profiles = graph.profiles.len();
        record_snapshot(base, &mut graph, &base_policy, query, &languages)?;
        graph.attach_runner_inputs(old_profiles);
    } else if query.base_ref.is_some() {
        graph.problem(".", "base-unavailable", "");
    }
    validate_contracts(&mut graph, &head, base.as_ref());
    let selected = head_enabled
        .into_iter()
        .filter(|lang| language == "all" || language == lang)
        .collect();
    Ok((graph, head_graph, selected))
}

fn affected_paths(
    graph: &mut Consumption,
    changed: &[String],
) -> (BTreeSet<String>, Vec<String>, bool) {
    let mut seeds: BTreeSet<_> = changed.iter().cloned().collect();
    for target in changed {
        let mut members = graph
            .available
            .iter()
            .filter(|path| within(path, target))
            .peekable();
        if members.peek().is_some() {
            seeds.extend(members.cloned());
        } else if !graph.global_files.contains(target) {
            let scope = owner(target, &graph.execution_roots).to_owned();
            graph.problem(target, "unknown-changed-path", &scope);
        }
    }
    let global = seeds.iter().any(|path| {
        graph.global_files.contains(path)
            || graph
                .global_prefixes
                .iter()
                .any(|prefix| path.starts_with(prefix))
    });
    let mut affected = graph.reachable(seeds);
    let scopes: BTreeSet<_> = graph.problems.values().flatten().cloned().collect();
    let scopes: BTreeSet<_> = scopes
        .iter()
        .filter(|scope| {
            !scopes
                .iter()
                .any(|other| other != *scope && within(scope, other))
        })
        .collect();
    if !scopes.is_empty() {
        let scope_paths = graph
            .available
            .iter()
            .filter(|path| scopes.iter().any(|scope| within(path, scope)))
            .cloned()
            .collect();
        affected.extend(graph.reachable(scope_paths));
    }
    let scopes = scopes
        .into_iter()
        .map(|scope| {
            if scope.is_empty() {
                ".".to_owned()
            } else {
                scope.clone()
            }
        })
        .collect();
    (affected, scopes, global)
}
