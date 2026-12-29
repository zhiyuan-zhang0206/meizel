use super::{TypeScriptDependencies, ts_test_facts::VITEST_EXCLUDES};
use crate::{
    model::parent_of,
    universe::{Universe, path_glob},
};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

const CONFIG_EXTENSIONS: &[&str] = &[".ts", ".mts", ".cts", ".js", ".mjs", ".cjs"];
const SOURCE_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const DEPENDENCY_TABLES: &[&str] = &[
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];
const VITEST_ROOT_KEYS: &[&str] = &["test", "root", "resolve", "envDir", "mode", "plugins"];
const VITEST_TEST_KEYS: &[&str] = &[
    "name",
    "dir",
    "include",
    "exclude",
    "setupFiles",
    "globalSetup",
    "environment",
    "globals",
    "env",
    "testTimeout",
    "hookTimeout",
    "reporters",
    "outputFile",
    "pool",
    "fileParallelism",
    "isolate",
    "maxWorkers",
    "minWorkers",
    "passWithNoTests",
    "retry",
    "browser",
    "dangerouslyIgnoreUnhandledErrors",
    "snapshotEnvironment",
    "snapshotSerializers",
];
const PLAYWRIGHT_KEYS: &[&str] = &[
    "testDir",
    "testMatch",
    "testIgnore",
    "globalSetup",
    "globalTeardown",
    "timeout",
    "use",
    "reporter",
    "outputDir",
    "fullyParallel",
    "workers",
    "forbidOnly",
    "retries",
];
const SAFE_ENVIRONMENTS: &[&str] = &["node", "jsdom", "happy-dom", "edge-runtime"];
const SAFE_REPORTERS: &[&str] = &[
    "default", "verbose", "dot", "json", "junit", "tap", "tap-flat", "basic", "blob",
];
const UNSUPPORTED: &str = "unsupported-runner-config";

static DEFAULT_TEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:.*/)?[^/]*\.(?:test|spec)\.[cm]?[jt]sx?$").expect("default test file pattern")
});

pub(crate) struct RunnerProfile {
    pub runner: &'static str,
    pub package: String,
    pub config: Option<String>,
    pub files: Vec<String>,
    pub inputs: Vec<String>,
    pub incomplete_reason: Option<&'static str>,
    pub native_reasons: Vec<&'static str>,
}

#[derive(Default)]
pub(crate) struct TypeScriptTestCatalog {
    pub profiles: Vec<RunnerProfile>,
    pub native_reasons: BTreeMap<String, Vec<&'static str>>,
}

struct RunnerConfig {
    directory: String,
    include: Option<Vec<Regex>>,
    exclude: Vec<Regex>,
    inputs: BTreeSet<String>,
    native_reasons: BTreeSet<&'static str>,
    aliases: BTreeMap<String, Option<String>>,
}

type DiscoveryResult<T> = Result<T, &'static str>;

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or_default()
}

fn relative_to<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    if directory.is_empty() {
        Some(path)
    } else {
        path.strip_prefix(directory)?.strip_prefix('/')
    }
}

fn owner<'a>(path: &str, roots: &'a BTreeSet<&str>) -> &'a str {
    roots
        .iter()
        .copied()
        .filter(|root| relative_to(path, root).is_some())
        .max_by_key(|root| root.len())
        .unwrap_or("")
}

fn file(directory: &str, name: &str) -> String {
    if directory.is_empty() {
        name.to_owned()
    } else {
        format!("{directory}/{name}")
    }
}

fn join(directory: &str, path: &str) -> DiscoveryResult<String> {
    if path.is_empty() || path.starts_with('/') || path.contains(['\\', ':', '\0']) {
        return Err("invalid-runner-path");
    }
    let mut parts = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or("invalid-runner-path")?;
            }
            part => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

fn path(value: &Value, base: &str, config_dir: &str) -> DiscoveryResult<String> {
    if let Some(name) = value.as_str() {
        return join(base, name);
    }
    let anchored = value
        .get("$configPath")
        .and_then(Value::as_str)
        .ok_or(UNSUPPORTED)?;
    join(config_dir, anchored)
}

fn object(value: &Value) -> DiscoveryResult<&Map<String, Value>> {
    value.as_object().ok_or(UNSUPPORTED)
}

fn list(value: &Value, scalar: bool) -> DiscoveryResult<&[Value]> {
    match value {
        Value::Array(values) => Ok(values),
        Value::String(_) if scalar => Ok(std::slice::from_ref(value)),
        Value::Object(path) if scalar && path.contains_key("$configPath") => {
            Ok(std::slice::from_ref(value))
        }
        _ => Err(UNSUPPORTED),
    }
}

fn glob(pattern: &str) -> DiscoveryResult<Vec<Regex>> {
    const BAD_GLOB: &str = "unsupported-runner-glob";
    let mut unmatched = pattern.strip_prefix("./").unwrap_or(pattern);
    if unmatched.is_empty()
        || unmatched.contains(['\\', ':', '[', ']', '(', ')', '!', '+', '@', '\0'])
        || unmatched
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part != "**" && part.contains("**"))
    {
        return Err(BAD_GLOB);
    }
    let mut expanded = vec![String::new()];
    while let Some((prefix, tail)) = unmatched.split_once('{') {
        if prefix.contains('}') {
            return Err(BAD_GLOB);
        }
        let (choices, next) = tail.split_once('}').ok_or(BAD_GLOB)?;
        let choices = choices.split(',').collect::<Vec<_>>();
        if choices.len() < 2
            || expanded.len() * choices.len() > 64
            || choices.iter().any(|choice| {
                choice.is_empty()
                    || !choice
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'.' | b'-'))
            })
        {
            return Err(BAD_GLOB);
        }
        expanded = expanded
            .iter()
            .flat_map(|path| {
                choices
                    .iter()
                    .map(move |choice| format!("{path}{prefix}{choice}"))
            })
            .collect();
        unmatched = next;
    }
    if unmatched.contains('}') {
        return Err(BAD_GLOB);
    }
    expanded
        .iter()
        .map(|prefix| path_glob(&format!("{prefix}{unmatched}")).map_err(|_| BAD_GLOB))
        .collect()
}

fn globs(value: &Value, scalar: bool, absolute: bool) -> DiscoveryResult<Vec<Regex>> {
    let mut result = Vec::new();
    for value in list(value, scalar)? {
        let text = value.as_str().ok_or("unsupported-runner-glob")?;
        if absolute && !text.starts_with("**/") && !text.starts_with("./") {
            result.extend(glob(&format!("**/{text}"))?);
        } else {
            result.extend(glob(text)?);
        }
    }
    Ok(result)
}

fn local_input(
    universe: &Universe,
    value: &Value,
    base: &str,
    config_dir: &str,
) -> DiscoveryResult<String> {
    let path = path(value, base, config_dir)?;
    if universe.files.contains(&path) {
        Ok(path)
    } else {
        Err("missing-runner-input")
    }
}

fn serialized(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Object(options) => options.values().all(serialized),
        Value::Array(values) => values.iter().all(serialized),
        _ => true,
    }
}

fn known_reporters(value: &Value) -> DiscoveryResult<bool> {
    Ok(list(value, true)?.iter().all(|entry| {
        let reporter = entry
            .as_array()
            .and_then(|items| items.first())
            .unwrap_or(entry);
        reporter
            .as_str()
            .is_some_and(|name| SAFE_REPORTERS.contains(&name))
            && serialized(entry)
    }))
}

fn add_local_inputs(
    universe: &Universe,
    options: &Map<String, Value>,
    keys: &[&str],
    base: &str,
    config_dir: &str,
    inputs: &mut BTreeSet<String>,
) -> DiscoveryResult<()> {
    for key in keys {
        if let Some(value) = options.get(*key) {
            for source in list(value, true)? {
                inputs.insert(local_input(universe, source, base, config_dir)?);
            }
        }
    }
    Ok(())
}

fn vitest_config(
    universe: &Universe,
    package: &str,
    config: Option<&str>,
    options: &Map<String, Value>,
) -> DiscoveryResult<RunnerConfig> {
    let empty = Map::new();
    let test = options
        .get("test")
        .map(object)
        .transpose()?
        .unwrap_or(&empty);
    let config_dir = config.map_or(package, parent_of);
    if options
        .keys()
        .any(|key| !VITEST_ROOT_KEYS.contains(&key.as_str()))
        || test
            .keys()
            .any(|key| !VITEST_TEST_KEYS.contains(&key.as_str()))
        || options
            .get("plugins")
            .is_some_and(|p| !p.as_array().is_some_and(Vec::is_empty))
    {
        return Err(UNSUPPORTED);
    }
    let root = options
        .get("root")
        .map(|value| path(value, package, config_dir))
        .transpose()?
        .unwrap_or_else(|| package.to_owned());
    let directory = test
        .get("dir")
        .map(|value| path(value, &root, config_dir))
        .transpose()?
        .unwrap_or_else(|| root.clone());
    let include = test
        .get("include")
        .map(|value| globs(value, false, false))
        .transpose()?;
    let exclude = globs(
        test.get("exclude").unwrap_or(&json!(VITEST_EXCLUDES)),
        false,
        false,
    )?;
    let mut inputs = BTreeSet::new();
    let mut native_reasons = BTreeSet::new();
    add_local_inputs(
        universe,
        test,
        &["setupFiles", "globalSetup", "snapshotSerializers"],
        &root,
        config_dir,
        &mut inputs,
    )?;
    if let Some(value) = test.get("snapshotEnvironment") {
        inputs.insert(local_input(universe, value, &root, config_dir)?);
    }
    if let Some(value) = test.get("environment").filter(|value| {
        !value
            .as_str()
            .is_some_and(|name| SAFE_ENVIRONMENTS.contains(&name))
    }) {
        if value.as_str().is_some_and(|name| name.starts_with('.')) {
            inputs.insert(local_input(universe, value, &root, config_dir)?);
        }
        native_reasons.insert("custom-runner-environment");
    }
    let mut aliases = BTreeMap::new();
    if let Some(resolve) = options.get("resolve") {
        let resolve = object(resolve)?;
        if resolve.keys().any(|key| key != "alias") {
            return Err(UNSUPPORTED);
        }
        for (name, value) in resolve
            .get("alias")
            .map(object)
            .transpose()?
            .unwrap_or(&empty)
        {
            let replacement = if value.is_object() {
                Some(path(value, &root, config_dir)?)
            } else if value.is_string() {
                None
            } else {
                return Err(UNSUPPORTED);
            };
            aliases.insert(name.clone(), replacement);
        }
    }
    if !options
        .get("envDir")
        .is_some_and(|value| value == &Value::Bool(false))
    {
        let env_dir = options
            .get("envDir")
            .map(|value| path(value, &root, config_dir))
            .transpose()?
            .unwrap_or(root);
        inputs.extend(
            universe
                .files
                .iter()
                .filter(|file| parent_of(file) == env_dir && basename(file).starts_with(".env"))
                .cloned(),
        );
    }
    if let Some(browser) = test.get("browser")
        && object(browser)?
            .get("enabled")
            .is_some_and(|value| value != &Value::Bool(false))
    {
        native_reasons.insert("vitest-browser");
    }
    if test
        .get("retry")
        .is_some_and(|value| value.as_f64() != Some(0.0))
        || config.is_some_and(|name| {
            basename(name)
                .split(['.', '_', '-'])
                .any(|part| part == "flaky")
        })
    {
        native_reasons.insert("runner-retry-or-flaky");
    }
    if test
        .get("isolate")
        .is_some_and(|value| value != &Value::Bool(true))
        || test
            .get("pool")
            .is_some_and(|value| !matches!(value.as_str(), Some("threads" | "forks")))
    {
        native_reasons.insert("runner-shared-state");
    }
    if test
        .get("dangerouslyIgnoreUnhandledErrors")
        .is_some_and(|value| value != &Value::Bool(false))
    {
        native_reasons.insert("runner-ignores-unhandled-errors");
    }
    if let Some(reporters) = test.get("reporters")
        && !known_reporters(reporters)?
    {
        native_reasons.insert("custom-runner-reporter");
    }
    if !options.values().all(serialized) {
        native_reasons.insert("opaque-runner-options");
    }
    Ok(RunnerConfig {
        directory,
        include,
        exclude,
        inputs,
        native_reasons,
        aliases,
    })
}

fn playwright_config(
    universe: &Universe,
    package: &str,
    config: Option<&str>,
    options: &Map<String, Value>,
) -> DiscoveryResult<RunnerConfig> {
    if options
        .keys()
        .any(|key| !PLAYWRIGHT_KEYS.contains(&key.as_str()))
    {
        return Err(UNSUPPORTED);
    }
    let base = config.map_or(package, parent_of);
    let directory = options
        .get("testDir")
        .map(|value| path(value, base, base))
        .transpose()?
        .unwrap_or_else(|| base.to_owned());
    let include = options
        .get("testMatch")
        .map(|value| globs(value, true, true))
        .transpose()?;
    let mut exclude = options
        .get("testIgnore")
        .map(|value| globs(value, true, true))
        .transpose()?
        .unwrap_or_default();
    exclude.extend(glob("**/node_modules/**")?);
    let mut inputs = BTreeSet::new();
    add_local_inputs(
        universe,
        options,
        &["globalSetup", "globalTeardown"],
        base,
        base,
        &mut inputs,
    )?;
    Ok(RunnerConfig {
        directory,
        include,
        exclude,
        inputs,
        native_reasons: BTreeSet::from(["playwright"]),
        aliases: BTreeMap::new(),
    })
}

fn aliases_resolved<'a>(
    universe: &Universe,
    scan: &'a TypeScriptDependencies,
    aliases: &BTreeMap<String, Option<String>>,
    consumers: impl IntoIterator<Item = &'a str>,
) -> bool {
    // Runner aliases add a resolution condition. The graph must already contain the tracked
    // candidates this condition can select before its file closure can be used.
    let mut pending: Vec<_> = consumers.into_iter().collect();
    let mut visited = BTreeSet::new();
    while let Some(source) = pending.pop() {
        if !visited.insert(source) {
            continue;
        }
        let Some(facts) = scan.sources.get(source) else {
            continue;
        };
        for dependency in &facts.imports {
            pending.extend(dependency.targets.iter().map(String::as_str));
            let spec = dependency
                .specifier
                .split(['?', '#'])
                .next()
                .unwrap_or_default();
            let mut matches = aliases.iter().filter(|(name, _)| {
                spec == name.as_str()
                    || spec
                        .strip_prefix(name.as_str())
                        .is_some_and(|tail| tail.starts_with('/'))
            });
            let Some((name, replacement)) = matches.next() else {
                continue;
            };
            let Some(replacement) = replacement.as_ref().filter(|_| matches.next().is_none())
            else {
                return false;
            };
            let tail = spec[name.len()..]
                .strip_prefix('/')
                .unwrap_or(&spec[name.len()..]);
            let path = if tail.is_empty() {
                replacement.clone()
            } else {
                let Ok(path) = join(replacement, tail) else {
                    return false;
                };
                path
            };
            if universe.files.contains(&path) {
                if !dependency.targets.contains(&path) {
                    return false;
                }
                continue;
            }
            if universe.files.contains(&file(&path, "package.json")) {
                return false;
            }
            let mut found = false;
            for stem in [&path, &file(&path, "index")] {
                for extension in SOURCE_EXTENSIONS.iter().copied().chain([".json"]) {
                    let candidate = format!("{stem}{extension}");
                    if universe.files.contains(&candidate) {
                        if !dependency.targets.contains(&candidate) {
                            return false;
                        }
                        found = true;
                    }
                }
            }
            if !found {
                return false;
            }
        }
    }
    true
}

fn profile(
    universe: &Universe,
    scan: &TypeScriptDependencies,
    runner: &'static str,
    package: &str,
    config: Option<&str>,
    roots: &BTreeSet<&str>,
) -> RunnerProfile {
    let config_input = config.filter(|path| universe.files.contains(*path));
    let empty = Map::new();
    let options = match (config, config_input) {
        (Some(_), Some(path)) => scan
            .runner_facts
            .get(path)
            .and_then(|facts| facts.config_options.as_ref())
            .ok_or(UNSUPPORTED),
        (Some(_), None) => Err("missing-runner-config"),
        (None, _) => Ok(&empty),
    };
    let parsed = options.and_then(|options| match runner {
        "vitest" => vitest_config(universe, package, config, options),
        _ => playwright_config(universe, package, config, options),
    });
    let (mut parsed, mut incomplete_reason) = match parsed {
        Ok(config) => (config, None),
        Err(reason) => (
            RunnerConfig {
                directory: package.to_owned(),
                include: None,
                exclude: VITEST_EXCLUDES
                    .iter()
                    .flat_map(|pattern| glob(pattern).expect("default exclude pattern"))
                    .collect(),
                inputs: BTreeSet::new(),
                native_reasons: if runner == "playwright" {
                    BTreeSet::from(["playwright"])
                } else {
                    BTreeSet::new()
                },
                aliases: BTreeMap::new(),
            },
            Some(reason),
        ),
    };
    let mut files = Vec::new();
    for path in &universe.files_sorted {
        let Some(relative) = relative_to(path, &parsed.directory) else {
            continue;
        };
        if parsed.exclude.iter().any(|glob| glob.is_match(relative)) {
            continue;
        }
        let included = if runner == "playwright" && config.is_none() {
            scan.runner_facts
                .get(path)
                .is_some_and(|facts| facts.runner == Some(runner))
                && owner(path, roots) == package
        } else if let Some(include) = &parsed.include {
            include.iter().any(|glob| glob.is_match(relative))
        } else {
            DEFAULT_TEST.is_match(relative)
        };
        if included {
            files.push(path.clone());
            if !SOURCE_EXTENSIONS.iter().any(|ext| path.ends_with(ext)) {
                incomplete_reason.get_or_insert("unsupported-runner-source");
            } else if !scan.runner_facts.contains_key(path) {
                incomplete_reason.get_or_insert("runner-source-unavailable");
            }
        }
    }
    if incomplete_reason.is_none()
        && !parsed.aliases.is_empty()
        && !aliases_resolved(
            universe,
            scan,
            &parsed.aliases,
            files.iter().chain(&parsed.inputs).map(String::as_str),
        )
    {
        incomplete_reason = Some("unresolved-runner-alias");
    }
    parsed.inputs.extend(config_input.map(str::to_owned));
    RunnerProfile {
        runner,
        package: package.to_owned(),
        config: config.map(str::to_owned),
        files,
        inputs: parsed.inputs.into_iter().collect(),
        incomplete_reason,
        native_reasons: parsed.native_reasons.into_iter().collect(),
    }
}

fn config_name(path: &str) -> Option<&'static str> {
    let (stem, extension) = basename(path).rsplit_once('.')?;
    if !CONFIG_EXTENSIONS.iter().any(|ext| ext[1..] == *extension) {
        return None;
    }
    ["vitest", "playwright"].into_iter().find(|runner| {
        stem.strip_prefix(runner)
            .is_some_and(|rest| rest.starts_with('.') && rest.ends_with(".config"))
    })
}

fn has_vitest(universe: &Universe, package: &str) -> bool {
    let file = file(package, "package.json");
    let manifest = universe
        .files
        .contains(&file)
        .then(|| universe.load_text(&file).ok())
        .flatten()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    manifest.is_some_and(|manifest| {
        DEPENDENCY_TABLES.iter().any(|kind| {
            manifest
                .get(kind)
                .and_then(Value::as_object)
                .is_some_and(|table| table.contains_key("vitest"))
        })
    })
}

pub(crate) fn discover_typescript_tests(
    universe: &Universe,
    package_roots: &[String],
    scan: &TypeScriptDependencies,
    explicit_configs: &[String],
) -> TypeScriptTestCatalog {
    let roots: BTreeSet<_> = package_roots
        .iter()
        .map(String::as_str)
        .chain([""])
        .collect();
    let explicit: BTreeSet<_> = explicit_configs.iter().map(String::as_str).collect();
    let paths: BTreeSet<_> = universe
        .files_sorted
        .iter()
        .map(String::as_str)
        .chain(explicit.iter().copied())
        .collect();
    let mut groups: BTreeMap<(&str, &str), BTreeSet<String>> = BTreeMap::new();
    for path in paths {
        let package = owner(path, &roots);
        let facts = scan.runner_facts.get(path);
        if let Some(runner) = facts.and_then(|facts| facts.runner) {
            groups.entry((runner, package)).or_default();
        }
        let detected = facts.and_then(|facts| facts.config_runner);
        if let Some(runner) = config_name(path)
            .or(detected.filter(|runner| matches!(*runner, "vitest" | "playwright")))
            .or(explicit
                .contains(path)
                .then_some(detected.unwrap_or("vitest")))
        {
            groups
                .entry((runner, package))
                .or_default()
                .insert(path.to_owned());
        }
    }
    for package in roots
        .iter()
        .copied()
        .filter(|root| has_vitest(universe, root))
    {
        groups.entry(("vitest", package)).or_default();
    }
    let mut catalog = TypeScriptTestCatalog::default();
    for ((runner, package), mut paths) in groups {
        if paths.is_empty()
            && runner == "vitest"
            && let Some(config) = CONFIG_EXTENSIONS
                .iter()
                .map(|ext| file(package, &format!("vite.config{ext}")))
                .find(|path| universe.files.contains(path))
        {
            paths.insert(config);
        }
        let standard: Vec<_> = CONFIG_EXTENSIONS
            .iter()
            .map(|ext| file(package, &format!("{runner}.config{ext}")))
            .collect();
        let selected = standard.iter().find(|path| paths.contains(*path));
        paths.retain(|path| {
            explicit.contains(path.as_str()) || Some(path) == selected || !standard.contains(path)
        });
        if paths.is_empty() {
            catalog
                .profiles
                .push(profile(universe, scan, runner, package, None, &roots));
        } else {
            catalog.profiles.extend(
                paths
                    .iter()
                    .map(|path| profile(universe, scan, runner, package, Some(path), &roots)),
            );
        }
    }

    let mut memberships: BTreeMap<&str, (usize, BTreeSet<&str>)> = BTreeMap::new();
    for profile in &catalog.profiles {
        for path in &profile.files {
            let (count, reasons) = memberships.entry(path).or_default();
            *count += 1;
            reasons.extend(profile.native_reasons.iter().copied());
        }
    }
    for (path, (count, mut reasons)) in memberships {
        if let Some(facts) = scan.runner_facts.get(path) {
            reasons.extend(facts.native_reasons.iter().copied());
        }
        if count > 1 {
            reasons.insert("multiple-runner-profiles");
        }
        if !reasons.is_empty() {
            catalog
                .native_reasons
                .insert(path.to_owned(), reasons.into_iter().collect());
        }
    }
    catalog
}

#[cfg(test)]
mod tests {
    use super::super::ts_test_facts::scan_test_facts;
    use super::*;
    use oxc_allocator::Allocator;
    use oxc_parser::Parser;
    use oxc_semantic::SemanticBuilder;
    use oxc_span::SourceType;
    use std::path::PathBuf;

    fn scan_config_and_sources(
        files: &[(&str, &str)],
        explicit: &[String],
    ) -> TypeScriptTestCatalog {
        let mut paths = files
            .iter()
            .map(|(path, _)| (*path).to_owned())
            .collect::<Vec<_>>();
        paths.sort();
        let universe = Universe::from_parts(PathBuf::from("/synthetic"), Vec::new(), paths);
        let mut scan = TypeScriptDependencies::default();
        for (path, text) in files {
            let allocator = Allocator::default();
            let parsed =
                Parser::new(&allocator, text, SourceType::from_path(path).unwrap()).parse();
            assert!(parsed.diagnostics.is_empty());
            let semantic = SemanticBuilder::new()
                .with_build_nodes(true)
                .build(&parsed.program);
            scan.runner_facts.insert(
                (*path).to_owned(),
                scan_test_facts(&parsed.program, &semantic.semantic),
            );
        }
        discover_typescript_tests(&universe, &["ui".to_owned()], &scan, explicit)
    }

    #[test]
    fn runner_profiles_distinguish_configs_and_registration_bindings() {
        let catalog = scan_config_and_sources(
            &[
                (
                    "ui/cfg/vitest.config.mts",
                    r#"
                import path from "node:path";
                import { configDefaults as defaults, defineConfig as config } from "vitest/config";
                export default config({
                    resolve: { alias: { "@": path.resolve(import.meta.dirname, "../src") } },
                    test: { exclude: [...defaults.exclude, "src/**/flaky/**"],
                            setupFiles: ["./cfg/setup.ts"], globals: false }
                });
            "#,
                ),
                (
                    "ui/cfg/vitest.flaky.config.mts",
                    r#"
                import { defineConfig } from "vitest/config";
                export default defineConfig({
                    test: { include: ["src/**/flaky/**/*.test.{ts,tsx}"], fileParallelism: false }
                });
            "#,
                ),
                ("ui/cfg/setup.ts", ""),
                (
                    "ui/src/a.test.ts",
                    r#"
                import { describe, test as check } from "vitest";
                describe("suite", () => check("runs", () => {}));
                function unrelated(check: { skip: () => void }) { check.skip(); }
            "#,
                ),
                (
                    "ui/src/b.spec.ts",
                    r#"
                import { it as check } from "vitest";
                check.skipIf(true)("conditional", () => {});
                check.only("focused", () => {});
                check.todo("later");
                check.skip("skipped", () => {});
                for (const label of ["one"]) check(label, () => {});
            "#,
                ),
                (
                    "ui/src/browser.spec.ts",
                    r#"
                import { test } from "@playwright/test";
                test("browser", async ({ page }) => { await page.goto("/"); });
            "#,
                ),
                (
                    "ui/src/flaky/c.test.tsx",
                    "import { test } from 'vitest'; test('race', () => {});",
                ),
            ],
            &[],
        );
        let main = catalog
            .profiles
            .iter()
            .find(|p| p.config.as_deref() == Some("ui/cfg/vitest.config.mts"))
            .unwrap();
        assert_eq!(main.incomplete_reason, None);
        assert_eq!(
            main.files,
            [
                "ui/src/a.test.ts",
                "ui/src/b.spec.ts",
                "ui/src/browser.spec.ts"
            ]
        );
        assert_eq!(main.inputs, ["ui/cfg/setup.ts", "ui/cfg/vitest.config.mts"]);
        let flaky = catalog
            .profiles
            .iter()
            .find(|p| p.config.as_deref() == Some("ui/cfg/vitest.flaky.config.mts"))
            .unwrap();
        assert_eq!(flaky.incomplete_reason, None);
        assert_eq!(flaky.files, ["ui/src/flaky/c.test.tsx"]);
        assert!(!catalog.native_reasons.contains_key("ui/src/a.test.ts"));
        assert_eq!(
            catalog.native_reasons["ui/src/b.spec.ts"],
            [
                "dynamic-test-registration",
                "test-only",
                "test-skip",
                "test-todo"
            ]
        );
        assert!(catalog.native_reasons["ui/src/browser.spec.ts"].contains(&"playwright"));
    }

    #[test]
    fn runner_alias_must_already_be_covered_by_dependency_edges() {
        let paths = ["other/value.ts", "src/value.ts", "src/test.ts"];
        let universe = Universe::from_parts(
            PathBuf::from("/synthetic"),
            Vec::new(),
            paths.iter().map(ToString::to_string).collect(),
        );
        let mut scan = TypeScriptDependencies::default();
        scan.sources.insert(
            "src/test.ts".to_owned(),
            super::super::SourceDependencies {
                imports: vec![super::super::ModuleImport {
                    specifier: "@/value".to_owned(),
                    targets: BTreeSet::from(["src/value.ts".to_owned()]),
                    local: true,
                }],
                config: None,
                dynamic: false,
            },
        );
        let alias = |target: &str| BTreeMap::from([("@".to_owned(), Some(target.to_owned()))]);
        assert!(aliases_resolved(
            &universe,
            &scan,
            &alias("src"),
            ["src/test.ts"]
        ));
        assert!(!aliases_resolved(
            &universe,
            &scan,
            &alias("other"),
            ["src/test.ts"]
        ));
    }

    #[test]
    fn dynamic_runner_config_keeps_its_candidate_and_full_reason() {
        let catalog = scan_config_and_sources(
            &[
                (
                    "runner.mts",
                    r#"
                import { defineConfig } from "vitest/config";
                export default defineConfig(() => ({ test: { include: process.env.GLOBS?.split(",") } }));
            "#,
                ),
                (
                    "src/a.test.ts",
                    "import { test } from 'vitest'; test('defined', () => {});",
                ),
            ],
            &["runner.mts".to_owned()],
        );
        let profile = catalog
            .profiles
            .iter()
            .find(|p| p.config.as_deref() == Some("runner.mts"))
            .unwrap();
        assert_eq!(profile.package, "");
        assert_eq!(profile.incomplete_reason, Some("unsupported-runner-config"));
        assert_eq!(profile.files, ["src/a.test.ts"]);
    }
}
