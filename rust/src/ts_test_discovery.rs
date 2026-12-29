use super::{TypeScriptDependencies, ts_test_facts::VITEST_EXCLUDES};
use crate::{
    model::parent_of,
    universe::{Universe, path_glob},
};
use regex::Regex;

#[path = "ts_runner_config_values.rs"]
mod config_values;
use config_values::ConfigValues;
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
const VITEST_ROOT_KEYS: &[&str] = &[
    "test",
    "root",
    "resolve",
    "envDir",
    "mode",
    "plugins",
    "oxc",
    "define",
    "server",
    "build",
    "preview",
    "base",
    "esbuild",
    "css",
    "clearScreen",
    "logLevel",
];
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
    "restoreMocks",
    "clearMocks",
    "mockReset",
    "unstubEnvs",
    "unstubGlobals",
    "css",
    "sequence",
    "deps",
    "alias",
    "coverage",
    "teardownTimeout",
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
    pub config_sources: Vec<String>,
    pub aliases: Vec<(String, String)>,
    pub incomplete_reason: Option<&'static str>,
    pub native_reasons: Vec<&'static str>,
}

#[derive(Default)]
pub(crate) struct TypeScriptTestCatalog {
    pub profiles: Vec<RunnerProfile>,
    pub native_reasons: BTreeMap<String, Vec<&'static str>>,
}

struct RunnerPattern {
    directory: String,
    absolute_patterns: bool,
    include: Option<Vec<Regex>>,
    exclude: Vec<Regex>,
}

struct RunnerConfig {
    patterns: Vec<RunnerPattern>,
    inputs: BTreeSet<String>,
    native_reasons: BTreeSet<&'static str>,
    aliases: Vec<(String, String)>,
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
    if let Some(anchored) = value.get("$repoPath").and_then(Value::as_str) {
        return Ok(anchored.to_owned());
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
        Value::Object(path)
            if scalar && (path.contains_key("$repoPath") || path.contains_key("$regex")) =>
        {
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
        if absolute && let Some(regex) = value.get("$regex").and_then(Value::as_array) {
            let [pattern, flags] = regex.as_slice() else {
                return Err("unsupported-runner-glob");
            };
            let pattern = pattern.as_str().ok_or("unsupported-runner-glob")?;
            let flags = flags.as_str().ok_or("unsupported-runner-glob")?;
            if !matches!(flags, "" | "i")
                || pattern.is_empty()
                || pattern.contains(['^', '\n', '\r'])
                || pattern.replace("(?:", "").contains("(?")
                || pattern
                    .split('\\')
                    .skip(1)
                    .any(|tail| tail.starts_with(|ch: char| "123456789kpPuUwWsSdD".contains(ch)))
            {
                return Err("unsupported-runner-glob");
            }
            result.push(
                regex::RegexBuilder::new(pattern)
                    .case_insensitive(flags == "i")
                    .build()
                    .map_err(|_| "unsupported-runner-glob")?,
            );
            continue;
        }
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
        Value::Object(options) if options.keys().any(|key| key.starts_with('$')) => {
            options.len() == 1
                && ["$regex", "$repoPath", "$null"]
                    .iter()
                    .any(|key| options.contains_key(*key))
        }
        Value::Object(options) => options.values().all(serialized),
        Value::Array(values) => values.iter().all(serialized),
        _ => true,
    }
}

fn known_plugin(plugin: &Value) -> bool {
    if plugin == &Value::Bool(false) || plugin.get("$null").is_some() {
        return true;
    }
    let Some([module, arguments]) = plugin
        .get("$plugin")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    else {
        return false;
    };
    let allowed: &[&str] = match module.as_str() {
        Some("@vitejs/plugin-react") => &[
            "include",
            "exclude",
            "jsxImportSource",
            "jsxRuntime",
            "reactRefreshHost",
            "fastRefresh",
        ],
        Some("@vitejs/plugin-react-swc") => &["include", "exclude", "jsxImportSource", "devTarget"],
        Some("vite-plugin-svgr") => &["include", "exclude"],
        Some("@tailwindcss/vite" | "build-dev-html") => &[],
        _ => return false,
    };
    arguments
        .as_array()
        .is_some_and(|arguments| match arguments.as_slice() {
            [] => true,
            [config] => config.as_object().is_some_and(|config| {
                config
                    .iter()
                    .all(|(key, value)| allowed.contains(&key.as_str()) && serialized(value))
            }),
            _ => false,
        })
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
        || options.get("plugins").is_some_and(|value| {
            !value
                .as_array()
                .is_some_and(|plugins| plugins.iter().all(known_plugin))
        })
        || options.iter().any(|(key, value)| {
            !matches!(
                key.as_str(),
                "server" | "build" | "preview" | "test" | "resolve" | "plugins"
            ) && !serialized(value)
        })
        || test
            .iter()
            .any(|(key, value)| !matches!(key.as_str(), "sequence" | "alias") && !serialized(value))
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
    if let Some(coverage) = test.get("coverage") {
        let coverage = object(coverage)?;
        if coverage.contains_key("customProviderModule")
            || coverage
                .get("provider")
                .is_some_and(|value| !matches!(value.as_str(), Some("v8" | "istanbul")))
        {
            return Err(UNSUPPORTED);
        }
        if coverage
            .get("enabled")
            .is_some_and(|value| value != &Value::Bool(false))
        {
            native_reasons.insert("runner-coverage");
        }
    }
    if let Some(sequence) = test.get("sequence") {
        for (key, value) in object(sequence)? {
            if key == "sequencer" {
                let path = value
                    .get("$localImport")
                    .and_then(Value::as_str)
                    .ok_or(UNSUPPORTED)?;
                inputs.insert(path.to_owned());
                native_reasons.insert("custom-runner-sequencer");
            } else if !serialized(value) {
                return Err(UNSUPPORTED);
            }
        }
    }
    let resolve = options
        .get("resolve")
        .map(object)
        .transpose()?
        .unwrap_or(&empty);
    if resolve
        .keys()
        .any(|key| !matches!(key.as_str(), "alias" | "dedupe"))
        || resolve.get("dedupe").is_some_and(|value| {
            !value
                .as_array()
                .is_some_and(|values| values.iter().all(|item| item.is_string()))
        })
    {
        return Err(UNSUPPORTED);
    }
    let aliases = merge_aliases(resolve.get("alias"), test.get("alias"))?;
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
    Ok(RunnerConfig {
        patterns: vec![RunnerPattern {
            directory,
            absolute_patterns: false,
            include,
            exclude,
        }],
        inputs,
        native_reasons,
        aliases,
    })
}

fn alias_entries(value: &Value) -> DiscoveryResult<Vec<(String, String)>> {
    let repo_path = |value: &Value| {
        value
            .get("$repoPath")
            .and_then(Value::as_str)
            .map(|name| {
                if name.is_empty() {
                    ".".to_owned()
                } else {
                    name.to_owned()
                }
            })
            .ok_or(UNSUPPORTED)
    };
    if let Some(entries) = value.get("$aliasObject").and_then(Value::as_array) {
        return entries
            .iter()
            .map(|entry| {
                let [key, value] = entry.as_array().map(Vec::as_slice).ok_or(UNSUPPORTED)? else {
                    return Err(UNSUPPORTED);
                };
                Ok((
                    key.as_str()
                        .filter(|key| !key.is_empty())
                        .ok_or(UNSUPPORTED)?
                        .to_owned(),
                    repo_path(value)?,
                ))
            })
            .collect();
    }
    list(value, false)?
        .iter()
        .map(|entry| {
            let entry = object(entry)?;
            if entry.len() != 2 {
                return Err(UNSUPPORTED);
            }
            Ok((
                entry
                    .get("find")
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                    .ok_or(UNSUPPORTED)?
                    .to_owned(),
                repo_path(entry.get("replacement").ok_or(UNSUPPORTED)?)?,
            ))
        })
        .collect()
}

fn merge_aliases(
    resolve: Option<&Value>,
    test: Option<&Value>,
) -> DiscoveryResult<Vec<(String, String)>> {
    let mut resolve_entries = resolve.map(alias_entries).transpose()?.unwrap_or_default();
    let mut test_entries = test.map(alias_entries).transpose()?.unwrap_or_default();
    if resolve.is_some_and(|value| value.get("$aliasObject").is_some())
        && test.is_some_and(|value| value.get("$aliasObject").is_some())
    {
        for (name, target) in test_entries {
            if let Some((_, current)) = resolve_entries.iter_mut().find(|(key, _)| *key == name) {
                *current = target;
            } else {
                resolve_entries.push((name, target));
            }
        }
        Ok(resolve_entries)
    } else {
        test_entries.extend(resolve_entries);
        let mut seen = BTreeSet::new();
        test_entries.retain(|(name, _)| seen.insert(name.clone()));
        Ok(test_entries)
    }
}

fn playwright_config(
    universe: &Universe,
    package: &str,
    config: Option<&str>,
    options: &Map<String, Value>,
) -> DiscoveryResult<RunnerConfig> {
    let base = config.map_or(package, parent_of);
    let empty = Map::new();
    let projects = match options.get("projects") {
        Some(value) => list(value, false)?
            .iter()
            .map(object)
            .collect::<DiscoveryResult<Vec<_>>>()?,
        None => vec![&empty],
    };
    let mut inputs = BTreeSet::new();
    add_local_inputs(
        universe,
        options,
        &["globalSetup", "globalTeardown"],
        base,
        base,
        &mut inputs,
    )?;
    let mut patterns = Vec::with_capacity(projects.len());
    let names: BTreeSet<_> = projects
        .iter()
        .filter_map(|project| project.get("name").and_then(Value::as_str))
        .collect();
    for project in std::iter::once(options).chain(projects.iter().copied()) {
        if project.get("name").is_some_and(|name| !name.is_string())
            || project
                .get("teardown")
                .is_some_and(|name| name.as_str().is_none_or(|name| !names.contains(name)))
        {
            return Err(UNSUPPORTED);
        }
        if let Some(dependencies) = project.get("dependencies")
            && list(dependencies, false)?
                .iter()
                .any(|entry| entry.as_str().is_none_or(|name| !names.contains(name)))
        {
            return Err(UNSUPPORTED);
        }
    }
    for project in projects {
        let get = |key| project.get(key).or_else(|| options.get(key));
        if get("respectGitIgnore").is_some_and(|value| value != &Value::Bool(false)) {
            return Err(UNSUPPORTED);
        }
        let directory = get("testDir")
            .map(|value| path(value, base, base))
            .transpose()?
            .unwrap_or_else(|| base.to_owned());
        let include = get("testMatch")
            .map(|value| globs(value, true, true))
            .transpose()?;
        let mut exclude = get("testIgnore")
            .map(|value| globs(value, true, true))
            .transpose()?
            .unwrap_or_default();
        exclude.extend(glob("**/node_modules/**")?);
        add_local_inputs(
            universe,
            project,
            &["globalSetup", "globalTeardown"],
            base,
            base,
            &mut inputs,
        )?;
        patterns.push(RunnerPattern {
            directory,
            absolute_patterns: true,
            include,
            exclude,
        });
    }
    Ok(RunnerConfig {
        patterns,
        inputs,
        native_reasons: BTreeSet::from(["playwright"]),
        aliases: Vec::new(),
    })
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
    let mut values = ConfigValues::new(universe, scan, package, runner == "playwright");
    let options = match (config, config_input) {
        (Some(_), Some(path)) => values.load(path),
        (Some(_), None) => Err("missing-runner-config"),
        (None, _) => Ok(Map::new()),
    };
    let parsed = options.and_then(|options| match runner {
        "vitest" => vitest_config(universe, package, config, &options),
        _ => playwright_config(universe, package, config, &options),
    });
    let config_sources = if parsed.is_ok() {
        values.sources
    } else {
        BTreeSet::new()
    };
    let (mut parsed, mut incomplete_reason) = match parsed {
        Ok(config) => (config, None),
        Err(reason) => (
            RunnerConfig {
                patterns: vec![RunnerPattern {
                    directory: package.to_owned(),
                    absolute_patterns: false,
                    include: None,
                    exclude: VITEST_EXCLUDES
                        .iter()
                        .flat_map(|pattern| glob(pattern).expect("default exclude pattern"))
                        .collect(),
                }],
                inputs: BTreeSet::new(),
                native_reasons: if runner == "playwright" {
                    BTreeSet::from(["playwright"])
                } else {
                    BTreeSet::new()
                },
                aliases: Vec::new(),
            },
            Some(reason),
        ),
    };
    let mut files = Vec::new();
    for path in &universe.files_sorted {
        let included = parsed.patterns.iter().any(|pattern| {
            let Some(relative) = relative_to(path, &pattern.directory) else {
                return false;
            };
            let subject = if pattern.absolute_patterns {
                path
            } else {
                relative
            };
            if pattern.exclude.iter().any(|glob| glob.is_match(subject)) {
                return false;
            }
            if runner == "playwright" && config.is_none() {
                scan.runner_facts
                    .get(path)
                    .is_some_and(|facts| facts.runner == Some(runner))
                    && owner(path, roots) == package
            } else if let Some(include) = &pattern.include {
                include.iter().any(|glob| glob.is_match(subject))
            } else {
                DEFAULT_TEST.is_match(relative)
            }
        });
        if included {
            files.push(path.clone());
            if !SOURCE_EXTENSIONS.iter().any(|ext| path.ends_with(ext)) {
                incomplete_reason.get_or_insert("unsupported-runner-source");
            } else if !scan.runner_facts.contains_key(path) {
                incomplete_reason.get_or_insert("runner-source-unavailable");
            }
        }
    }
    parsed.inputs.extend(values.inputs);
    parsed.inputs.extend(config_input.map(str::to_owned));
    RunnerProfile {
        runner,
        package: package.to_owned(),
        config: config.map(str::to_owned),
        files,
        inputs: parsed.inputs.into_iter().collect(),
        config_sources: config_sources.into_iter().collect(),
        aliases: parsed.aliases,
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
#[path = "ts_test_discovery_tests.rs"]
mod tests;
