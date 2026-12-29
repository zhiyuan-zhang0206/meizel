// File consumption is indexed in reverse so one traversal can cross package and language edges.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::cmd_query::python_reverse_edges;
use crate::model::parent_of;
use crate::policy::{Policy, native_path, parse_policy_text};
use crate::scan_cache::ScanCacheContext;
use crate::ts_config::is_project;
use crate::ts_dependency_cache::scan_dependencies_cached;
use crate::ts_scanner::{TypeScriptDependencies, discover_typescript_tests};
use crate::ts_workspace::package_name;
use crate::universe::{Universe, path_glob};

#[path = "test_runner_queries.rs"]
mod runner_queries;
#[path = "ts_context.rs"]
mod ts_context;

use runner_queries::profile_node;
pub(crate) use runner_queries::{
    PreparedRun, PythonClosureGroups, PythonSourceInputs, PythonTestInputs, RunnerProfile,
    TestQuery, prepare_run, query_runner_tests, regular_digests, snapshot_digests,
};
use ts_context::{CandidateInputs, ResolveContext, contextual_source, resolve_context};

struct GraphQuery<'a> {
    changed: &'a [String],
    language: &'a str,
    base_ref: Option<&'a str>,
    include_tests: bool,
    package: Option<&'a str>,
    config: Option<&'a str>,
    cache: &'a ScanCacheContext,
    digests: Option<&'a BTreeMap<String, String>>,
}

impl<'a> GraphQuery<'a> {
    fn impact(
        changed: &'a [String],
        language: &'a str,
        base_ref: Option<&'a str>,
        cache: &'a ScanCacheContext,
    ) -> Self {
        Self {
            changed,
            language,
            base_ref,
            include_tests: false,
            package: None,
            config: None,
            cache,
            digests: None,
        }
    }
}

const POLICY: &str = "meizel.policy.toml";
const SOURCE_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const PNPM_LOCK: &str = "pnpm-lock.yaml";
const PNPM_WORKSPACE: &str = "pnpm-workspace.yaml";
const PY_PINS: &[&str] = &["pyproject.toml", "uv.lock", "pytest.ini", ".python-version"];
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
        let scope = if scope.is_empty() {
            let directory = parent_of(path);
            if directory.is_empty() {
                path
            } else {
                directory
            }
        } else {
            scope
        };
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

    fn reachable(&self, seeds: BTreeSet<String>, include_dynamic: bool) -> BTreeSet<String> {
        let mut reached: BTreeSet<_> = seeds
            .iter()
            .map(|path| node("bytes", path))
            .filter(|path| self.reverse.contains_key(path))
            .collect();
        reached.extend(seeds);
        self.consumers_of(reached, include_dynamic)
    }

    fn consumers_of(
        &self,
        mut reached: BTreeSet<String>,
        include_dynamic: bool,
    ) -> BTreeSet<String> {
        let mut pending: VecDeque<_> = reached.iter().cloned().collect();
        while let Some(path) = pending.pop_front() {
            if let Some(consumers) = self.reverse.get(&path) {
                for consumer in consumers {
                    if (include_dynamic || !consumer.starts_with("\0ts-dynamic-inputs:"))
                        && reached.insert(consumer.clone())
                    {
                        pending.push_back(consumer.clone());
                    }
                }
            }
        }
        reached
    }

    fn local_scopes<'a>(&'a self, path: &'a str) -> impl Iterator<Item = &'a str> {
        std::iter::successors((!path.is_empty()).then_some(path), move |current| {
            let parent = parent_of(current);
            (!parent.is_empty() && !self.execution_roots.contains(*current)).then_some(parent)
        })
    }

    fn relevant_problems(
        &self,
        paths: BTreeSet<String>,
        include_inputs: bool,
    ) -> BTreeMap<Issue, BTreeSet<String>> {
        if self.problems.is_empty() {
            return BTreeMap::new();
        }
        let mut forward = if include_inputs {
            self.forward()
        } else {
            BTreeMap::new()
        };
        // Dynamic candidates are possible inputs to an already unbounded file.
        forward.retain(|path, _| !path.starts_with("\0ts-dynamic-inputs:"));
        let inputs = if include_inputs {
            runner_queries::inputs(&forward, "", Some(paths))
        } else {
            paths
        };
        let mut scopes = BTreeSet::from(["."]);
        for path in &inputs {
            if path.starts_with("\0contract:") {
                for source in forward.get(path).into_iter().flatten() {
                    if let Some(source) = source.strip_prefix("\0bytes:") {
                        scopes.extend(self.local_scopes(source));
                    }
                }
            } else if let Some(source) = ["\0py-pins:", "\0ts-pins:", "\0project:"]
                .iter()
                .find_map(|prefix| path.strip_prefix(prefix))
            {
                scopes.extend(self.local_scopes(source));
            } else if let Some(source) = contextual_source(path) {
                scopes.extend(self.local_scopes(source));
            } else if !path.starts_with('\0') {
                scopes.extend(self.local_scopes(path));
            }
        }
        self.problems
            .iter()
            .filter_map(|(issue, owners)| {
                let selected: BTreeSet<_> = owners
                    .iter()
                    .filter(|scope| scopes.contains(scope.as_str()))
                    .cloned()
                    .collect();
                (!selected.is_empty()).then(|| (issue.clone(), selected))
            })
            .collect()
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
    workspaces: BTreeMap<String, Vec<String>>,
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
            .filter(|(root, patterns)| {
                within(owner, root)
                    && (owner == *root
                        || workspace_patterns(
                            &owner[root.len() + usize::from(!root.is_empty())..],
                            patterns,
                        ))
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
            PNPM_WORKSPACE => read().and_then(|text| {
                let members = pnpm_members(&text)?;
                layout.workspaces.insert(root.to_owned(), members);
                layout
                    .patches
                    .entry(root.to_owned())
                    .or_default()
                    .extend(pnpm_patches(&text));
                Ok(())
            }),
            _ => {
                if name == PNPM_LOCK {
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
    for (root, patterns) in &layout.workspaces {
        layout.roots.insert(root.clone());
        if patterns.iter().any(|pattern| {
            pattern.is_empty()
                || pattern.starts_with('/')
                || pattern.contains(['[', ']', '{', '}', '\\'])
        }) {
            graph.problem(
                &file(root, PNPM_WORKSPACE),
                "invalid-typescript-layout",
                root,
            );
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
        let path = file(root, PNPM_LOCK);
        if !universe.files.contains(&path) {
            continue;
        }
        if let Ok(text) = universe.load_text(&path) {
            layout.installs.insert(path, pnpm_importers(&text));
        } else {
            graph.problem(&path, "invalid-typescript-layout", root);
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
    let local_lock = file(owner, PNPM_LOCK);
    let has_local_lock = universe.files.contains(&local_lock);
    let mut pins = BTreeSet::from([
        file(owner, "package.json"),
        file(owner, ".npmrc"),
        ".npmrc".to_owned(),
        local_lock,
    ]);
    for root in &workspaces {
        pins.insert(file(root, PNPM_WORKSPACE));
        let path = file(root, PNPM_LOCK);
        if !universe.files.contains(&path) || root == owner {
            continue;
        }
        let relative = &owner[root.len() + usize::from(!root.is_empty())..];
        let verified = layout
            .installs
            .get(&path)
            .is_some_and(|members| members.contains(relative));
        if !has_local_lock || verified {
            pins.extend([
                path.clone(),
                file(root, "package.json"),
                file(root, ".npmrc"),
            ]);
            if !verified {
                graph.problem(&path, "unverified-workspace-lock", owner);
            }
        }
    }
    for root in workspaces.iter().map(String::as_str).chain([owner]) {
        if root != owner && has_local_lock && !pins.contains(&file(root, PNPM_LOCK)) {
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
                .filter(|pin| universe.files.contains(pin) && basename(pin) == PNPM_LOCK),
        );
}

fn add_typescript(
    universe: &Universe,
    graph: &mut Consumption,
    policy: &Policy,
    query: &GraphQuery<'_>,
    digests: Option<&BTreeMap<String, String>>,
    use_cache: bool,
) {
    let layout = typescript_layout(universe, graph, policy);
    let paths = universe.files_ending(SOURCE_EXTENSIONS);
    let mut scan = scan_dependencies_cached(universe, &paths, policy, true, digests, use_cache);
    admit_workspace_assets(universe, &layout, &mut scan);
    let profiles = ts_profiles(universe, graph, &layout, &scan, query, policy);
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
    for (path, code) in &scan.problems {
        graph.problem(path, code, owner(path, &layout.roots));
    }
    let mut styles = BTreeMap::new();
    let mut public_urls = BTreeMap::new();
    let mut public_missing = BTreeSet::new();
    for path in universe.files_ending(&[".css"]) {
        let stylesheet = add_css(universe, graph, &path, &layout);
        styles.insert(path.clone(), stylesheet.targets);
        if !stylesheet.public_urls.is_empty() {
            public_missing.extend(
                stylesheet
                    .public_missing
                    .into_iter()
                    .map(|url| (path.clone(), url)),
            );
            public_urls.insert(path, stylesheet.public_urls);
        }
    }
    let inputs = CandidateInputs {
        sources: &scan.sources,
        styles: &styles,
        public_urls: &public_urls,
        files: &universe.files,
        missing_public_urls: &public_missing,
    };
    let resolved = add_ts_resolution_contexts(graph, &scan, &layout, &profiles, &inputs, query);
    for (path, _) in public_missing.difference(&resolved) {
        graph.problem(
            path,
            "unresolved-stylesheet-input",
            owner(path, &layout.roots),
        );
    }
    let mut providers_by_package = BTreeMap::<String, BTreeSet<String>>::new();
    let mut dynamic = BTreeSet::new();
    for (src, facts) in scan.sources {
        let package = owners[src.as_str()];
        if let Some(config) = facts.config {
            graph.consumes(&src, [config]);
        }
        if facts.dynamic {
            dynamic.insert(src.clone());
        }
        for import in facts.imports {
            let clean = crate::ts_scanner::clean_specifier(&import.specifier);
            let name = package_name(clean).unwrap_or("");
            let suffix = &import.specifier[clean.len()..];
            if !matches!(
                suffix,
                "" | "?raw"
                    | "?url"
                    | "?inline"
                    | "?react"
                    | "?worker"
                    | "?sharedworker"
                    | "?worker&url"
                    | "?worker&inline"
            ) {
                graph.problem(&src, "unknown-typescript-loader", package);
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
                        providers_by_package
                            .entry(package.to_owned())
                            .or_default()
                            .insert(provider.to_owned());
                        graph.consumes(&src, [node("ts-pins", provider)]);
                    }
                }
            } else if !NODE_BUILTINS
                .split_ascii_whitespace()
                .any(|builtin| builtin == name)
                && !import.specifier.starts_with("node:")
                && (import.local || layout.providers.contains_key(name))
                && !src.ends_with(".d.ts")
                && !resolved.contains(&(src.clone(), import.specifier.clone()))
            {
                let providers = layout.providers.get(name);
                graph.problem(&src, "unresolved-typescript-import", package);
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
        let observed = providers_by_package
            .get(package)
            .cloned()
            .unwrap_or_default();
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
                providers_by_package
                    .entry(package.to_owned())
                    .or_default()
                    .insert(provider.clone());
                if !observed.contains(provider) {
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
                providers_by_package
                    .entry(package.to_owned())
                    .or_default()
                    .insert(target.to_owned());
            }
        }
    }
    if !dynamic.is_empty() {
        add_dynamic_imports(universe, graph, &layout, dynamic, &providers_by_package);
    }
}

fn ts_profiles(
    universe: &Universe,
    graph: &mut Consumption,
    layout: &TypeScriptLayout,
    scan: &TypeScriptDependencies,
    query: &GraphQuery<'_>,
    policy: &Policy,
) -> Vec<RunnerProfile> {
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
    let catalog = discover_typescript_tests(universe, &roots, scan, &explicit_configs);
    let profiles: Vec<_> = catalog
        .profiles
        .into_iter()
        .map(|profile| RunnerProfile {
            runner: profile.runner.to_owned(),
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
            aliases: profile.aliases,
            config_sources: profile.config_sources,
        })
        .collect();
    if !query.include_tests {
        return profiles;
    }
    graph.add_profiles(profiles.iter().cloned());
    let native_paths = policy.names("test-graph", "native-paths");
    for path in profiles.iter().flat_map(|profile| &profile.files) {
        if native_path(path, &native_paths) {
            graph
                .native_reasons
                .entry(path.clone())
                .or_default()
                .insert("native-path".to_owned());
        }
    }
    for (path, reasons) in catalog.native_reasons {
        graph
            .native_reasons
            .entry(path)
            .or_default()
            .extend(reasons.into_iter().map(str::to_owned));
    }
    let guarded = policy.names("test-graph", "guarded-globals");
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
        let reasons = graph.native_source.entry(path.clone()).or_default();
        reasons.extend(
            facts
                .native_reasons
                .iter()
                .map(|reason| (*reason).to_owned()),
        );
        if facts
            .network_globals
            .iter()
            .any(|name| !guarded.contains(name))
        {
            reasons.insert("network-input".to_owned());
        }
        graph
            .cwd_inputs
            .insert(path.clone(), facts.cwd_inputs.clone());
    }
    profiles
}

fn add_ts_resolution_contexts(
    graph: &mut Consumption,
    scan: &TypeScriptDependencies,
    layout: &TypeScriptLayout,
    profiles: &[RunnerProfile],
    inputs: &CandidateInputs<'_>,
    query: &GraphQuery<'_>,
) -> BTreeSet<(String, String)> {
    let mut resolved = BTreeSet::new();
    let mut unresolved = BTreeMap::<String, BTreeSet<(String, String)>>::new();
    let runtime_aliases = profiles.iter().any(|profile| !profile.aliases.is_empty())
        || scan
            .projects
            .values()
            .any(|project| !project.aliases.is_empty());
    let mut record = |context: ResolveContext<'_>, is_runner: bool| {
        let view = resolve_context(inputs, &context);
        for (source, paths) in view.inputs {
            graph.consumes(&source, paths);
        }
        for (path, _) in view.missing {
            graph.problem(&path, "unresolved-typescript-import", context.package);
        }
        if is_runner {
            unresolved
                .entry(context.package.to_owned())
                .or_default()
                .extend(view.unresolved.difference(&view.resolved).cloned());
        }
        resolved.extend(view.resolved);
    };
    for (config, project) in &scan.projects {
        if project.sources.is_empty()
            || (project.aliases.is_empty() && inputs.public_urls.is_empty())
        {
            continue;
        }
        let project_node = node("project", config);
        let roots = project
            .sources
            .iter()
            .map(|source| {
                let mut consumers = BTreeSet::from([project_node.clone()]);
                if !query.include_tests {
                    consumers.insert(source.clone());
                }
                (source.clone(), consumers)
            })
            .collect();
        record(
            ResolveContext {
                identity: config,
                package: owner(config, &layout.roots),
                roots,
                aliases: &[],
                project_aliases: &project.aliases,
            },
            false,
        );
    }
    for profile in profiles {
        if profile.incomplete_reason.is_some()
            || (!runtime_aliases && inputs.public_urls.is_empty())
        {
            continue;
        }
        let marker = profile_node(profile);
        let default = file(&profile.package, "tsconfig.json");
        let roots = profile
            .files
            .iter()
            .chain(scan.sources.keys().filter(|path| {
                !query.include_tests
                    && !profile.aliases.is_empty()
                    && owner(path, &layout.roots) == profile.package
            }));
        let mut groups = BTreeMap::<&str, BTreeMap<String, BTreeSet<String>>>::new();
        for source in roots {
            let config = scan
                .sources
                .get(source)
                .and_then(|source| source.config.as_deref())
                .filter(|config| scan.projects.contains_key(*config))
                .unwrap_or(&default);
            groups
                .entry(config)
                .or_default()
                .insert(source.clone(), BTreeSet::from([source.clone()]));
        }
        if groups.is_empty() {
            groups.insert(&default, BTreeMap::new());
        }
        for (config, mut roots) in groups {
            for setup in profile
                .inputs
                .iter()
                .filter(|path| !profile.config_sources.contains(path))
            {
                roots
                    .entry(setup.clone())
                    .or_default()
                    .insert(marker.clone());
            }
            let identity = format!("{marker}\0{config}");
            record(
                ResolveContext {
                    identity: &identity,
                    package: &profile.package,
                    roots,
                    aliases: &profile.aliases,
                    project_aliases: scan
                        .projects
                        .get(config)
                        .map_or(&[][..], |project| &project.aliases),
                },
                true,
            );
        }
    }
    for (package, problems) in unresolved {
        for (path, specifier) in problems.intersection(&resolved) {
            let code = if inputs
                .missing_public_urls
                .contains(&(path.clone(), specifier.clone()))
            {
                "unresolved-stylesheet-input"
            } else {
                "unresolved-typescript-import"
            };
            graph.problem(path, code, &package);
        }
    }
    resolved
}

fn add_dynamic_imports(
    universe: &Universe,
    graph: &mut Consumption,
    layout: &TypeScriptLayout,
    dynamic: BTreeSet<String>,
    providers: &BTreeMap<String, BTreeSet<String>>,
) {
    let mut packages: BTreeSet<_> = dynamic
        .iter()
        .map(|path| owner(path, &layout.roots))
        .collect();
    let mut pending: VecDeque<_> = packages.iter().copied().collect();
    while let Some(package) = pending.pop_front() {
        for provider in providers.get(package).into_iter().flatten() {
            if packages.insert(provider) {
                pending.push_back(provider);
            }
        }
    }
    for package in &packages {
        let marker = node("ts-dynamic-inputs", package);
        graph.consumes(&marker, [node("ts-pins", package)]);
        graph.consumes(
            &marker,
            providers
                .get(*package)
                .into_iter()
                .flatten()
                .map(|provider| node("ts-dynamic-inputs", provider)),
        );
    }
    for path in &universe.files_sorted {
        let package = owner(path, &layout.roots);
        if packages.contains(package) {
            graph.consumes_bytes(&node("ts-dynamic-inputs", package), [path]);
        }
    }
    for path in dynamic {
        let package = owner(&path, &layout.roots);
        graph.consumes(&path, [node("ts-dynamic-inputs", package)]);
        graph
            .opaque
            .entry(path.clone())
            .or_insert_with(|| format!("dynamic-import:{path}"));
    }
}

static CSS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@import\s+["']([^"']+)["']|url\(\s*["']?([^"'\s)]+)"#)
        .expect("CSS import pattern")
});
static CSS_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/").expect("CSS comment pattern"));

fn css_export_targets(value: &Value, targets: &mut Vec<String>) {
    match value {
        Value::String(path) => targets.push(path.clone()),
        Value::Array(entries) => {
            for entry in entries {
                css_export_targets(entry, targets);
            }
        }
        Value::Object(conditions) => {
            for name in ["style", "sass", "import", "require", "default"] {
                if let Some(entry) = conditions.get(name) {
                    css_export_targets(entry, targets);
                }
            }
        }
        _ => {}
    }
}

fn workspace_resource_targets(
    universe: &Universe,
    layout: &TypeScriptLayout,
    spec: &str,
) -> BTreeSet<String> {
    let Some(name) = package_name(spec) else {
        return BTreeSet::new();
    };
    let subpath = spec[name.len()..].trim_start_matches('/');
    let requested = if subpath.is_empty() {
        ".".to_owned()
    } else {
        format!("./{subpath}")
    };
    let mut targets = BTreeSet::new();
    for provider in layout.providers.get(name).into_iter().flatten() {
        let manifest = &layout.packages[provider];
        let mut relative = Vec::new();
        if let Some(exports) = manifest.get("exports").filter(|value| !value.is_null()) {
            if let Some(entries) = exports
                .as_object()
                .filter(|entries| entries.keys().any(|key| key.starts_with('.')))
            {
                if let Some(value) = entries.get(&requested) {
                    css_export_targets(value, &mut relative);
                } else {
                    for (key, value) in entries {
                        if let Some((prefix, suffix)) = key.split_once('*')
                            && let Some(matched) = requested
                                .strip_prefix(prefix)
                                .and_then(|rest| rest.strip_suffix(suffix))
                        {
                            let mut matches = Vec::new();
                            css_export_targets(value, &mut matches);
                            relative.extend(
                                matches
                                    .into_iter()
                                    .map(|target| target.replace('*', matched)),
                            );
                        }
                    }
                }
            } else if requested == "." {
                css_export_targets(exports, &mut relative);
            }
        } else if !subpath.is_empty() {
            relative.push(subpath.to_owned());
        } else if let Some(style) = manifest.get("style") {
            css_export_targets(style, &mut relative);
        }
        targets.extend(
            relative
                .iter()
                .filter_map(|path| local_path(provider, path))
                .filter(|target| universe.files.contains(target) && within(target, provider)),
        );
    }
    targets
}

fn admit_workspace_assets(
    universe: &Universe,
    layout: &TypeScriptLayout,
    scan: &mut TypeScriptDependencies,
) {
    for source in scan.sources.values_mut() {
        for dependency in &mut source.imports {
            let clean = crate::ts_scanner::clean_specifier(&dependency.specifier);
            if dependency.targets.is_empty()
                && let Some(name) = package_name(clean)
                && layout.providers.contains_key(name)
                && let Some(subpath) = clean
                    .strip_prefix(name)
                    .and_then(|part| part.strip_prefix('/'))
                && basename(subpath).contains('.')
                && !SOURCE_EXTENSIONS
                    .iter()
                    .any(|suffix| subpath.ends_with(suffix))
            {
                dependency.targets = workspace_resource_targets(universe, layout, clean);
            }
        }
    }
}

#[derive(Default)]
struct StylesheetInputs {
    targets: BTreeSet<String>,
    public_urls: BTreeSet<String>,
    public_missing: BTreeSet<String>,
}

fn add_css(
    universe: &Universe,
    graph: &mut Consumption,
    path: &str,
    layout: &TypeScriptLayout,
) -> StylesheetInputs {
    let package = owner(path, &layout.roots);
    let mut stylesheet = StylesheetInputs::default();
    let Ok(text) = universe.load_text(path) else {
        graph.problem(path, "invalid-stylesheet", package);
        return stylesheet;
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
        let clean = crate::ts_scanner::clean_specifier(spec);
        if let Some(relative) = clean.strip_prefix('/')
            && import.get(2).is_some()
        {
            let Some(url) = local_path("", relative).filter(|url| !url.is_empty()) else {
                graph.problem(path, "unresolved-stylesheet-input", package);
                continue;
            };
            let target = file(package, &format!("public/{url}"));
            stylesheet.public_urls.insert(url.clone());
            if universe.files.contains(&target) {
                graph.consumes_bytes(path, [target]);
            } else {
                stylesheet.public_missing.insert(url);
            }
            continue;
        }
        let workspace = workspace_resource_targets(universe, layout, clean);
        if let Some(target) =
            local_path(parent_of(path), clean).filter(|name| universe.files.contains(name))
        {
            stylesheet.targets.insert(target);
        } else if !workspace.is_empty() {
            stylesheet.targets.extend(workspace);
        } else if import.get(2).is_some()
            || clean.starts_with(['.', '/'])
            || package_name(clean).is_some_and(|name| layout.providers.contains_key(name))
        {
            graph.problem(path, "unresolved-stylesheet-input", package);
        }
    }
    graph.consumes(path, &stylesheet.targets);
    stylesheet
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
    let mut roots: BTreeSet<_> = universe
        .files_sorted
        .iter()
        .filter(|path| basename(path) == "pyproject.toml")
        .map(|path| parent_of(path).to_owned())
        .collect();
    roots.insert(String::new());
    graph.execution_roots.extend(roots.iter().cloned());
    for path in universe.files_ending(&[".py"]) {
        graph.output.insert(path.clone(), "python");
        graph.consumes(&path, [node("py-pins", owner(&path, &roots))]);
        let mut directory = parent_of(&path);
        loop {
            let conf = file(directory, "conftest.py");
            if universe.files.contains(&conf) {
                graph.consumes(&path, [conf]);
            }
            if directory.is_empty() {
                break;
            }
            directory = parent_of(directory);
        }
    }
    for root in &roots {
        let pin = node("py-pins", root);
        graph.consumes(
            &pin,
            PY_PINS
                .iter()
                .map(|name| file(root, name))
                .filter(|path| universe.files.contains(path)),
        );
        let lock = file(root, "uv.lock");
        if universe.files.contains(&lock) {
            graph.lockfiles.entry(pin).or_default().insert(lock);
        }
        let project = file(root, "pyproject.toml");
        if universe.files.contains(&project) {
            add_uv_workspace(universe, graph, &project, &roots);
        }
    }
    if let Ok(reverse) = python_reverse_edges(universe, changed) {
        for (path, consumers) in reverse {
            graph.reverse.entry(path).or_default().extend(consumers);
        }
    } else {
        graph.problem(".", "invalid-python-source", ".");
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
            graph.problem(&path, "unavailable-contract-path", ".");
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
            graph.problem(&path, "missing-contract-path", ".");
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
    let scan_typescript =
        languages.contains("typescript") && enabled.iter().any(|lang| lang == "typescript");
    let use_cache = query.cache.enabled && !snapshot.base;
    let scan_digests = if scan_typescript && use_cache && query.digests.is_none() {
        runner_queries::hash_snapshot(snapshot, query.cache).ok()
    } else {
        None
    };
    let digests = if snapshot.base {
        None
    } else {
        query.digests.or(scan_digests.as_ref())
    };
    if languages.contains("python") && enabled.iter().any(|lang| lang == "python") {
        add_python(universe, graph, query.changed);
        if query.include_tests {
            let inventory = crate::cmd_tests::python_test_inputs(
                universe,
                use_cache,
                digests,
                &snapshot.tracked,
            )?;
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
            graph.pytest_unbounded.extend(inventory.unbounded);
            let snapshot_name = if snapshot.base { "base" } else { "head" };
            for (index, (files, tests)) in inventory.closure_groups.into_iter().enumerate() {
                let group = node("pytest-inputs", &format!("{snapshot_name}:{index}"));
                graph.consumes_bytes(&group, files);
                for test in tests {
                    graph.consumes(&test, [&group]);
                }
            }
        }
    }
    if scan_typescript {
        add_typescript(universe, graph, policy, query, digests, use_cache);
    }
    add_contracts(snapshot, graph, policy);
    for path in snapshot.unavailable.iter().copied().chain(
        snapshot
            .directory_links
            .iter()
            .copied()
            .filter(|path| query.changed.iter().any(|changed| changed == path)),
    ) {
        let scope = owner(path, &graph.execution_roots).to_owned();
        graph.problem(path, "unavailable-snapshot-path", &scope);
    }
    Ok(())
}

pub(crate) fn impacted_files(
    tracked: &Universe,
    changed: &[String],
    language: &str,
    base_ref: Option<&str>,
    cache: &ScanCacheContext,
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
        &GraphQuery::impact(changed, language, base_ref, cache),
    )?;
    let (mut affected, scopes, global, diagnostics) =
        affected_paths(&mut graph, changed, BTreeSet::new(), true);
    if global {
        affected.extend(head_graph.output.keys().cloned());
        affected.extend(
            head_graph
                .projects
                .iter()
                .map(|config| node("project", config)),
        );
    }
    let physical: BTreeSet<_> = affected
        .iter()
        .map(|path| contextual_source(path).unwrap_or(path))
        .collect();
    let files: Vec<_> = head_graph
        .output
        .into_iter()
        .filter(|(path, lang)| selected.contains(*lang) && physical.contains(path.as_str()))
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
        diagnostics,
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
        graph.problem(POLICY, "invalid-policy", ".");
    }
    let head_enabled = head_policy.enabled_languages()?;
    let language = query.language;
    if language != "all" && !head_enabled.iter().any(|enabled| enabled == language) {
        graph.problem(POLICY, "language-disabled", ".");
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
        graph.problem(".", "base-unavailable", ".");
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
    listing: BTreeSet<String>,
    include_affected: bool,
) -> (BTreeSet<String>, Vec<String>, bool, Vec<Issue>) {
    let mut seeds: BTreeSet<_> = changed.iter().cloned().collect();
    for target in changed {
        let mut members = graph
            .available
            .iter()
            .filter(|path| within(path, target))
            .peekable();
        if members.peek().is_some() {
            seeds.extend(members.cloned());
        } else if !graph.global_files.contains(target)
            && !graph.problems.contains_key(&Issue {
                path: target.clone(),
                code: "unavailable-snapshot-path".to_owned(),
            })
        {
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
    let mut affected = if include_affected {
        graph.reachable(seeds.clone(), true)
    } else {
        BTreeSet::new()
    };
    // Speculative reachability selects unbounded consumers without widening structural fallback.
    let requested = if global {
        graph.available.clone()
    } else {
        let mut confirmed = graph.reachable(seeds.clone(), false);
        confirmed.extend(listing);
        confirmed
    };
    let mut problems = graph.relevant_problems(requested, false);
    if !global {
        for (issue, owners) in graph.relevant_problems(seeds, true) {
            problems.entry(issue).or_default().extend(owners);
        }
    }
    let mut scopes: BTreeSet<_> = problems.values().flatten().cloned().collect();
    if scopes.contains(".") {
        scopes = BTreeSet::from([".".to_owned()]);
        if include_affected {
            affected.extend(graph.reachable(graph.available.clone(), true));
        }
    } else if !scopes.is_empty() && include_affected {
        let scope_paths = graph
            .available
            .iter()
            .filter(|path| graph.local_scopes(path).any(|scope| scopes.contains(scope)))
            .cloned()
            .collect();
        affected.extend(graph.reachable(scope_paths, true));
    }
    (
        affected,
        scopes.into_iter().collect(),
        global,
        problems.into_keys().collect(),
    )
}
