//! Runner-bound test-result plans and exchange. The graph supplies file evidence, while
//! the outcome adapters verify that a real run observed the same invocation and inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::cmd_tests::{
    JsonFmt, JsonVal, cache_delete_many, cache_get_many, cache_items, cache_put_many, date_to_jdn,
    format_py_json, read_json_at, read_lines, read_text_at, relative_target, sha256_hex,
};
use crate::scan_cache::ScanCacheContext;
use crate::test_dependencies::{PreparedRun, prepare_run, snapshot_digests};
use crate::test_outcomes::{evaluate_outcomes, parse_reports};
use crate::universe::Universe;

const SCHEMA: &str = "v2";
const TOOL_VERSION: &str = "test-graph-v2";
const PASS_PREFIX: &str = "test-pass:v2:";
const LEGACY_PASS_PREFIX: &str = "test-pass:v1:";

pub(crate) struct PlanOptions {
    pub runner: String,
    pub package: Option<String>,
    pub lane: String,
    pub tests_file: Option<String>,
    pub closures_file: Option<String>,
    pub args: Vec<String>,
    pub inventory: Option<String>,
    pub execution: Option<String>,
    pub env: Vec<String>,
    pub ttl_days: i64,
}

pub(crate) enum TestCacheCmd {
    Plan(PlanOptions),
    Record {
        plan: String,
        junit: Vec<String>,
        vitest_json: Vec<String>,
        receipt: Option<String>,
        run: String,
    },
    Report {
        plan: String,
        junit: Vec<String>,
        vitest_json: Vec<String>,
        receipt: Option<String>,
        durations: Option<String>,
        strict: bool,
    },
    Export {
        ttl_days: i64,
    },
    Import {
        file: String,
        ttl_days: i64,
    },
    Prune {
        ttl_days: i64,
    },
}

type CommandResult = Result<(i32, Vec<String>, Vec<String>), String>;

pub(crate) fn run(
    universe: &Universe,
    base: &Path,
    cmd: &TestCacheCmd,
    today: &str,
    cache: &ScanCacheContext,
) -> CommandResult {
    match cmd {
        TestCacheCmd::Plan(options) => plan_run(universe, base, options, today, cache),
        TestCacheCmd::Record {
            plan,
            junit,
            vitest_json,
            receipt,
            run,
        } => outcomes_run(
            universe,
            base,
            RunReports {
                plan,
                junit,
                vitest_json,
                receipt: receipt.as_deref(),
            },
            cache,
            OutcomeCommand::Record { today, run },
        ),
        TestCacheCmd::Report {
            plan,
            junit,
            vitest_json,
            receipt,
            durations,
            strict,
        } => outcomes_run(
            universe,
            base,
            RunReports {
                plan,
                junit,
                vitest_json,
                receipt: receipt.as_deref(),
            },
            cache,
            OutcomeCommand::Report {
                today,
                durations: durations.as_deref(),
                strict: *strict,
            },
        ),
        TestCacheCmd::Export { ttl_days } => Ok((
            0,
            cache_items(universe, PASS_PREFIX)
                .into_iter()
                .filter_map(|(key, value)| {
                    let key = key.strip_prefix(PASS_PREFIX)?;
                    (is_digest(key) && is_fresh_pass(&value, SCHEMA, today, *ttl_days))
                        .then(|| output_json(&json!({"k": key, "v": value}), JsonFmt::Default))
                })
                .collect(),
            Vec::new(),
        )),
        TestCacheCmd::Import { file, ttl_days } => {
            import_passes(universe, base, file, today, *ttl_days)
        }
        TestCacheCmd::Prune { ttl_days } => {
            let stale: Vec<String> = [(PASS_PREFIX, SCHEMA), (LEGACY_PASS_PREFIX, "v1")]
                .into_iter()
                .flat_map(|(prefix, schema)| {
                    cache_items(universe, prefix)
                        .into_iter()
                        .filter_map(move |(key, value)| {
                            (!is_fresh_pass(&value, schema, today, *ttl_days)).then_some(key)
                        })
                })
                .collect();
            cache_delete_many(universe, &stale);
            response(0, &json!({"pruned": stale.len()}), JsonFmt::Default)
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Reason {
    code: String,
    path: String,
    scope: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    runner: String,
    package: String,
    config: Option<String>,
    lane: String,
    decision: String,
    affected: Vec<String>,
    collected: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inventory: Option<Vec<String>>,
    keys: BTreeMap<String, String>,
    skippable: Vec<String>,
    run: Vec<String>,
    uncacheable: BTreeMap<String, String>,
    unbounded: BTreeMap<String, String>,
    unanchored_sites: BTreeMap<String, Vec<(usize, String)>>,
    reasons: Vec<Reason>,
    snapshot: String,
    invocation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    plan_id: String,
}

impl Plan {
    fn reason(&mut self, code: &str, path: &str) {
        self.reasons.push(Reason {
            code: code.split(':').next().unwrap_or(code).to_string(),
            path: path.to_string(),
            scope: self.package.clone(),
        });
    }

    fn finish(mut self) -> Value {
        self.reasons.sort_unstable();
        self.reasons.dedup();
        let mut plan = serde_json::to_value(self).expect("serializable test plan");
        plan["plan_id"] = json!(canonical_digest(&plan));
        plan
    }
}

pub(crate) fn canonical_digest(value: &Value) -> String {
    let mut canonical = value.clone();
    // A transitive serde_json feature preserves insertion order. Sort every
    // object explicitly so this digest is shared with the Python implementation.
    canonical.sort_all_objects();
    sha256_hex(canonical.to_string().as_bytes())
}

fn digest_files<'a>(
    paths: impl IntoIterator<Item = &'a String>,
    digests: &BTreeMap<String, String>,
) -> String {
    let mut hash = Sha256::new();
    for path in paths {
        hash.update(path.as_bytes());
        hash.update(b"\0");
        hash.update(
            digests
                .get(path)
                .map_or("absent", String::as_str)
                .as_bytes(),
        );
        hash.update(b"\0");
    }
    format!("{:x}", hash.finalize())
}

fn snapshot(digests: &BTreeMap<String, String>) -> String {
    digest_files(digests.keys(), digests)
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_path(path: &str) -> bool {
    !path.contains(['\\', '\0'])
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

fn is_scope(path: &str) -> bool {
    path == "." || is_path(path)
}

fn is_path_list(paths: &[String]) -> bool {
    paths.iter().all(|path| is_path(path)) && paths.windows(2).all(|pair| pair[0] < pair[1])
}

fn is_partition(plan: &Plan) -> bool {
    let affected: BTreeSet<_> = plan.affected.iter().collect();
    let run: BTreeSet<_> = plan.run.iter().collect();
    let skipped: BTreeSet<_> = plan.skippable.iter().collect();
    let collected: BTreeSet<_> = plan.collected.iter().collect();
    run.is_disjoint(&skipped)
        && run.union(&skipped).copied().eq(affected.iter().copied())
        && affected.is_subset(&collected)
        && plan.inventory.as_ref().is_none_or(|files| {
            let inventory: BTreeSet<_> = files.iter().collect();
            is_path_list(files) && affected.is_subset(&inventory) && inventory.is_subset(&collected)
        })
        && skipped.iter().all(|path| plan.keys.contains_key(*path))
        && plan.keys.iter().all(|(path, key)| {
            is_digest(key)
                && affected.contains(path)
                && !plan.uncacheable.contains_key(path)
                && !plan.unbounded.contains_key(path)
        })
        && plan.uncacheable.keys().all(|path| run.contains(path))
        && plan.unbounded.keys().all(|path| run.contains(path))
}

fn read_plan(base: &Path, path: &str) -> Result<(Plan, Value), String> {
    let mut document = read_json_at(base, path)?;
    let invalid = || format!("{path}: invalid v2 test-cache plan");
    let plan: Plan = serde_json::from_value(document.clone()).map_err(|_| invalid())?;
    if plan.schema != SCHEMA
        || !matches!(plan.runner.as_str(), "pytest" | "vitest")
        || !matches!(plan.lane.as_str(), "static" | "native" | "all")
        || !is_scope(&plan.package)
        || document.get("config").is_none()
        || (document.get("inventory").is_some() && plan.inventory.is_none())
        || plan.config.as_deref().is_some_and(|path| !is_path(path))
        || !is_digest(&plan.snapshot)
        || !is_digest(&plan.invocation)
        || [&plan.collected, &plan.affected, &plan.skippable, &plan.run]
            .into_iter()
            .any(|paths| !is_path_list(paths))
        || !is_partition(&plan)
        || !match plan.decision.as_str() {
            "FULL" => plan.keys.is_empty(),
            "SKIP" => plan.affected.is_empty(),
            "SELECTED" => !plan.affected.is_empty(),
            _ => false,
        }
    {
        return Err(invalid());
    }
    document
        .as_object_mut()
        .ok_or_else(invalid)?
        .remove("plan_id");
    if canonical_digest(&document) != plan.plan_id {
        return Err(format!("{path}: v2 plan_id does not match the plan"));
    }
    document["plan_id"] = json!(&plan.plan_id);
    Ok((plan, document))
}

fn output_json(value: &Value, style: JsonFmt) -> String {
    fn convert(value: &Value) -> JsonVal {
        match value {
            Value::Null => JsonVal::Null,
            Value::Bool(value) => JsonVal::Bool(*value),
            Value::Number(n) => n.as_i64().map_or_else(
                || JsonVal::Float(n.as_f64().unwrap_or_default()),
                JsonVal::Int,
            ),
            Value::String(s) => JsonVal::Str(s.clone()),
            Value::Array(values) => JsonVal::Arr(values.iter().map(convert).collect()),
            Value::Object(record) => JsonVal::Obj(
                record
                    .iter()
                    .map(|(key, value)| (key.clone(), convert(value)))
                    .collect(),
            ),
        }
    }
    format_py_json(&convert(value), style)
}

fn response(code: i32, value: &Value, style: JsonFmt) -> CommandResult {
    Ok((code, vec![output_json(value, style)], Vec::new()))
}

struct RunnerArgs {
    config: Option<String>,
    normalized: Vec<String>,
    supported: bool,
}

impl RunnerArgs {
    fn parse(runner: &str, args: &[String]) -> Self {
        let mut parsed = Self {
            config: None,
            normalized: Vec::new(),
            supported: true,
        };
        if runner == "pytest" {
            parsed.supported = normalize_pytest(args, &mut parsed.normalized);
            return parsed;
        }
        let mut options = BTreeSet::new();
        let mut runs = 0;
        let mut rest = args.iter().peekable();
        while let Some(arg) = rest.next() {
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
            let report_option = matches!(
                flag,
                "--reporter" | "--outputFile" | "--outputFile.json" | "--outputFile.junit"
            );
            let expects_value = report_option
                || matches!(flag, "--config" | "--pool" | "--environment" | "--isolate");
            let value = inline.or_else(|| {
                if expects_value && rest.peek().is_some_and(|next| !next.starts_with('-')) {
                    rest.next().map(String::as_str)
                } else {
                    None
                }
            });
            let accepted = match (flag, value) {
                // Vitest loads other reporter names as executable modules.
                ("--reporter", value) => matches!(
                    value,
                    Some(
                        "agent"
                            | "blob"
                            | "default"
                            | "dot"
                            | "github-actions"
                            | "hanging-process"
                            | "json"
                            | "junit"
                            | "minimal"
                            | "tap"
                            | "tap-flat"
                            | "tree"
                            | "verbose"
                    )
                ),
                (_, Some(value)) if report_option => !value.is_empty(),
                ("run" | "--run", None) => {
                    runs += 1;
                    true
                }
                ("--config", Some(path)) if !path.is_empty() => {
                    let first_config = parsed.config.is_none();
                    if first_config {
                        parsed.config = Some(path.to_string());
                        parsed.normalized.push("--config".to_string());
                    }
                    first_config
                }
                ("--pool", Some("forks" | "threads"))
                | ("--environment", Some("node" | "jsdom" | "happy-dom"))
                | ("--isolate", Some("true"))
                    if options.insert(flag) =>
                {
                    parsed.normalized.push(format!("{flag}={}", value.unwrap()));
                    true
                }
                _ => false,
            };
            parsed.supported &= accepted;
        }
        parsed.supported &= runs == 1;
        parsed.normalized.insert(0, "run".to_string());
        if !parsed.supported {
            parsed.normalized = args.to_vec();
        }
        parsed
    }

    fn bind_config(&mut self, config: Option<&str>) {
        if self.supported && self.config.is_some() {
            let arg = self
                .normalized
                .iter_mut()
                .find(|arg| *arg == "--config")
                .unwrap();
            if let Some(path) = config {
                *arg = format!("--config={path}");
            } else {
                self.supported = false;
            }
        }
    }
}

fn normalize_pytest(args: &[String], kept: &mut Vec<String>) -> bool {
    let mut rest = args.iter();
    let mut positional = false;
    while let Some(arg) = rest.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        if positional {
            if arg.contains("::") {
                return false;
            }
        } else if arg == "--" {
            positional = true;
        } else if matches!(
            flag,
            "--keyword"
                | "--lf"
                | "--last-failed"
                | "--ff"
                | "--failed-first"
                | "--sw"
                | "--stepwise"
                | "--sw-skip"
                | "--stepwise-skip"
                | "-x"
                | "--exitfirst"
                | "--maxfail"
                | "--collect-only"
                | "--collectonly"
                | "--co"
                | "--pdb"
                | "--deselect"
                | "--pyargs"
        ) || flag
            .strip_prefix('-')
            .is_some_and(|short| short.trim_start_matches(['q', 'v']).starts_with(['k', 'x']))
        {
            return false;
        } else if matches!(
            flag,
            "--color"
                | "--tb"
                | "--durations"
                | "--durations-min"
                | "-n"
                | "--numprocesses"
                | "--dist"
                | "--splits"
                | "--splitting-algorithm"
                | "--group"
                | "--junitxml"
                | "--junit-xml"
        ) {
            let value = inline.or_else(|| {
                rest.next()
                    .map(String::as_str)
                    .filter(|value| !value.starts_with('-'))
            });
            if value.is_none_or(str::is_empty) {
                return false;
            }
            continue;
        } else if pytest_verbosity(arg)
            || arg.strip_prefix("-n").is_some_and(|value| {
                matches!(value, "auto" | "logical")
                    || (!value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()))
            })
        {
            continue;
        } else if matches!(
            flag,
            "-W" | "-m"
                | "-o"
                | "-p"
                | "-c"
                | "--override-ini"
                | "--rootdir"
                | "--confcutdir"
                | "--import-mode"
                | "--ignore"
                | "--ignore-glob"
        ) {
            kept.push(arg.clone());
            if inline.is_none() {
                let Some(value) = rest.next().filter(|value| !value.starts_with('-')) else {
                    return false;
                };
                kept.push(value.clone());
            }
            continue;
        } else if !arg.starts_with('-') && arg.contains("::") {
            return false;
        }
        kept.push(arg.clone());
    }
    true
}

fn pytest_verbosity(flag: &str) -> bool {
    if matches!(flag, "--quiet" | "--verbose" | "--no-header") {
        return true;
    }
    let Some(flags) = flag.strip_prefix('-') else {
        return false;
    };
    if let Some(report_chars) = flags.strip_prefix('r') {
        return !report_chars.is_empty() && report_chars.bytes().all(|c| c.is_ascii_alphabetic());
    }
    !flags.is_empty() && (flags.bytes().all(|c| c == b'q') || flags.bytes().all(|c| c == b'v'))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    schema: String,
    runner: String,
    package: String,
    config: Option<String>,
    profile: String,
    runtime: BTreeMap<String, String>,
    platform: String,
    architecture: String,
    dependency_identity: String,
    lockfiles: Vec<String>,
    isolated: bool,
    deterministic: bool,
    environment: BTreeMap<String, Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema: String,
    runner: String,
    package: String,
    config: Option<String>,
    profile: String,
    files: Vec<String>,
}

fn extra_environment(args: &[String]) -> Result<BTreeMap<String, Option<String>>, String> {
    let mut extra = BTreeMap::new();
    for item in args {
        let (name, value) = item
            .split_once('=')
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(|| "--env requires NAME=VALUE".to_string())?;
        extra.insert(name.to_string(), Some(value.to_string()));
    }
    Ok(extra)
}

fn policy_environment(universe: &Universe) -> Vec<String> {
    universe
        .load_text("meizel.policy.toml")
        .ok()
        .and_then(|source| toml::from_str::<toml::Value>(&source).ok())
        .and_then(|doc| {
            Some(
                doc.get("test-cache")?
                    .get("env")?
                    .as_array()?
                    .iter()
                    .filter_map(toml::Value::as_str)
                    .map(str::to_string)
                    .collect(),
            )
        })
        .unwrap_or_default()
}

fn execution_evidence(
    universe: &Universe,
    base: &Path,
    path: Option<&str>,
    plan: &Plan,
    lockfiles: &BTreeSet<String>,
    extra: &BTreeMap<String, Option<String>>,
) -> Result<Execution, &'static str> {
    let path = path.ok_or("missing-execution")?;
    let invalid = "invalid-execution";
    let doc = read_json_at(base, path).map_err(|_| invalid)?;
    if doc.get("config").is_none() {
        return Err(invalid);
    }
    let evidence: Execution = serde_json::from_value(doc).map_err(|_| invalid)?;
    let runtime_names: &[&str] = if plan.runner == "vitest" {
        &["node", "vitest", "vite"]
    } else {
        &["python", "pytest"]
    };
    if evidence.schema != SCHEMA
        || evidence.runner != plan.runner
        || evidence.package != plan.package
        || evidence.config != plan.config
        || [
            &evidence.profile,
            &evidence.platform,
            &evidence.architecture,
            &evidence.dependency_identity,
        ]
        .into_iter()
        .any(|value| value.trim().is_empty())
        || !evidence.isolated
        || !evidence.deterministic
        || !is_path_list(&evidence.lockfiles)
        || !evidence.lockfiles.iter().eq(lockfiles.iter())
        || !runtime_names.iter().all(|name| {
            evidence
                .runtime
                .get(*name)
                .is_some_and(|version| !version.trim().is_empty())
        })
        || evidence
            .runtime
            .values()
            .any(|version| version.trim().is_empty())
        || (plan.runner == "vitest"
            && !matches!(
                evidence.runtime["vitest"].split('.').next(),
                Some("4" | "5")
            ))
        || evidence
            .environment
            .keys()
            .any(|name| name.is_empty() || name.contains(['=', '\0']))
        || policy_environment(universe)
            .iter()
            .any(|name| !evidence.environment.contains_key(name))
        || extra.iter().any(|(name, value)| {
            evidence
                .environment
                .get(name)
                .is_some_and(|declared| declared != value)
        })
    {
        return Err(invalid);
    }
    Ok(evidence)
}

fn inventory_evidence(
    base: &Path,
    path: Option<&str>,
    plan: &Plan,
    lane_inventory: &[String],
    profile: Option<&str>,
) -> Result<Option<Vec<String>>, &'static str> {
    let path = path.ok_or("missing-inventory")?;
    let invalid = "invalid-inventory";
    let doc = read_json_at(base, path).map_err(|_| invalid)?;
    if doc.get("config").is_none() {
        return Err(invalid);
    }
    let mut inventory: Inventory = serde_json::from_value(doc).map_err(|_| invalid)?;
    inventory.files.sort_unstable();
    if inventory.schema != SCHEMA
        || !is_scope(&inventory.package)
        || inventory.profile.trim().is_empty()
        || inventory
            .config
            .as_deref()
            .is_some_and(|path| !is_path(path))
        || !is_path_list(&inventory.files)
    {
        return Err(invalid);
    }
    if inventory.runner != plan.runner
        || inventory.package != plan.package
        || inventory.config != plan.config
        || profile.is_some_and(|name| inventory.profile != name)
        || (inventory.files != plan.collected && inventory.files != lane_inventory)
    {
        return Err("inventory-mismatch");
    }
    Ok((inventory.files != plan.collected).then_some(inventory.files))
}

fn in_lane(lane: &str, native: bool) -> bool {
    lane == "all" || (lane == "native") == native
}

struct ExtraClosure {
    files: BTreeSet<String>,
    unbounded: Option<String>,
}

fn read_closures(
    base: &Path,
    path: Option<&str>,
    graph: &PreparedRun,
    lane: &str,
) -> Result<BTreeMap<String, ExtraClosure>, String> {
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ClosureEntry {
        #[serde(default)]
        files: Vec<String>,
        unbounded: Option<String>,
    }
    let document = read_json_at(base, path)?;
    let invalid = || format!("{path}: expected closures by test with files or an unbounded reason");
    let closures: BTreeMap<String, ClosureEntry> =
        serde_json::from_value(document.clone()).map_err(|_| invalid())?;
    let mut result = BTreeMap::new();
    for (test, entry) in closures {
        if !graph
            .tests
            .get(&test)
            .is_some_and(|reason| in_lane(lane, reason.is_some()))
        {
            return Err(format!(
                "{path}: {test}: test is outside the requested runner and lane"
            ));
        }
        if entry
            .unbounded
            .as_ref()
            .is_some_and(|reason| reason.trim().is_empty())
            || (document[&test].get("files").is_none() && entry.unbounded.is_none())
            || entry
                .files
                .iter()
                .any(|file| !is_path(file) || !graph.digests.contains_key(file))
        {
            return Err(format!("{path}: {test}: invalid test input closure"));
        }
        result.insert(
            test,
            ExtraClosure {
                files: entry.files.into_iter().collect(),
                unbounded: entry.unbounded,
            },
        );
    }
    Ok(result)
}

fn result_key(invocation: &str, test: &str, files: &str) -> String {
    canonical_digest(&json!({
        "schema": SCHEMA,
        "tool": TOOL_VERSION,
        "invocation": invocation,
        "test": test,
        "lane": "static",
        "files": files,
    }))
}

fn plan_run(
    universe: &Universe,
    base: &Path,
    options: &PlanOptions,
    today: &str,
    cache: &ScanCacheContext,
) -> CommandResult {
    if universe.git_common_dir().is_none() {
        return Err(format!(
            "{}: the test cache needs a git checkout",
            universe.root.display()
        ));
    }
    let package = options
        .package
        .as_deref()
        .map(|arg| relative_target(&universe.root, &universe.root, arg))
        .transpose()?
        .map(|path| {
            if path.is_empty() {
                ".".to_string()
            } else {
                path
            }
        });
    let extra = extra_environment(&options.env)?;
    let mut args = RunnerArgs::parse(&options.runner, &options.args);
    let graph = prepare_run(
        universe,
        &options.runner,
        package.as_deref(),
        args.config.as_deref(),
        cache,
    )?;
    args.bind_config(graph.config.as_deref());
    let collected: Vec<String> = graph.tests.keys().cloned().collect();
    let lane_inventory: Vec<String> = graph
        .tests
        .iter()
        .filter(|(_, native)| in_lane(&options.lane, native.is_some()))
        .map(|(test, _)| test.clone())
        .collect();
    let candidates: BTreeSet<String> = match options.tests_file.as_deref() {
        None => lane_inventory.iter().cloned().collect(),
        Some(path) => {
            let tests: BTreeSet<String> = read_lines(base, path)?.into_iter().collect();
            if let Some(test) = tests.iter().find(|test| {
                !graph
                    .tests
                    .get(*test)
                    .is_some_and(|reason| in_lane(&options.lane, reason.is_some()))
            }) {
                return Err(format!(
                    "{path}: {test}: test is outside the requested runner and lane"
                ));
            }
            tests
        }
    };
    let extra_closures = read_closures(
        base,
        options.closures_file.as_deref(),
        &graph,
        &options.lane,
    )?;
    let mut plan = Plan {
        schema: SCHEMA.to_string(),
        runner: options.runner.clone(),
        package: graph.package.clone(),
        config: graph.config.clone(),
        lane: options.lane.clone(),
        decision: "FULL".to_string(),
        affected: candidates.into_iter().collect(),
        collected,
        inventory: None,
        keys: BTreeMap::new(),
        skippable: Vec::new(),
        run: Vec::new(),
        uncacheable: BTreeMap::new(),
        unbounded: BTreeMap::new(),
        unanchored_sites: BTreeMap::new(),
        reasons: graph
            .issues
            .iter()
            .map(|issue| Reason {
                code: issue.code.clone(),
                path: issue.path.clone(),
                scope: issue.scope.clone(),
            })
            .collect(),
        snapshot: snapshot(&graph.digests),
        invocation: String::new(),
        plan_id: String::new(),
    };
    if !args.supported {
        plan.reason("unsupported-runner-args", ".");
    }
    let execution = match execution_evidence(
        universe,
        base,
        options.execution.as_deref(),
        &plan,
        &graph.lockfiles,
        &extra,
    ) {
        Ok(execution) => Some(execution),
        Err(reason) => {
            plan.reason(reason, ".");
            None
        }
    };
    let profile = execution
        .as_ref()
        .map(|execution| execution.profile.as_str());
    match inventory_evidence(
        base,
        options.inventory.as_deref(),
        &plan,
        &lane_inventory,
        profile,
    ) {
        Ok(inventory) => plan.inventory = inventory,
        Err(reason) => plan.reason(reason, "."),
    }
    let mut environment = execution
        .as_ref()
        .map_or_else(BTreeMap::new, |e| e.environment.clone());
    environment.extend(extra);
    let invocation_args = if args.supported {
        &args.normalized
    } else {
        &options.args
    };
    plan.invocation = canonical_digest(&json!({
        "runner": plan.runner,
        "package": plan.package,
        "config": plan.config,
        "args": invocation_args,
        "execution": execution,
        "environment": environment,
    }));
    let scope_proven = plan.reasons.is_empty();
    if scope_proven {
        plan.decision = if plan.affected.is_empty() {
            "SKIP"
        } else {
            "SELECTED"
        }
        .to_string();
    }
    for test in plan.affected.clone() {
        let native = graph.tests[&test]
            .as_ref()
            .map(|reason| format!("native-lane:{reason}"));
        let closure = graph.inputs.get(&test);
        let extra = extra_closures.get(&test);
        let unbounded = closure
            .and_then(|closure| closure.unbounded.as_deref())
            .or_else(|| extra.and_then(|entry| entry.unbounded.as_deref()));
        if let Some(reason) = unbounded {
            plan.unbounded.insert(test.clone(), reason.to_string());
            plan.reason(reason, &test);
        }
        if let Some(reason) = native
            .or_else(|| graph.forbidden.get(&test).cloned())
            .or_else(|| unbounded.map(str::to_string))
        {
            plan.reason(&reason, &test);
            plan.uncacheable.insert(test, reason);
        } else if let Some(closure) = closure {
            if scope_proven {
                let files_digest = match extra {
                    Some(entry) => digest_files(closure.files.union(&entry.files), &graph.digests),
                    None => digest_files(closure.files.iter(), &graph.digests),
                };
                let key = result_key(&plan.invocation, &test, &files_digest);
                plan.keys.insert(test, key);
            }
        } else {
            plan.reason("no-closure", &test);
            plan.uncacheable.insert(test, "no-closure".to_string());
        }
    }
    plan.unanchored_sites = plan
        .unbounded
        .values()
        .filter_map(|reason| {
            let path = reason.strip_prefix("unanchored-read:")?;
            let sites = graph.unanchored_sites.get(path)?;
            (!sites.is_empty()).then(|| (path.to_string(), sites.clone()))
        })
        .collect();
    if scope_proven
        && snapshot_digests(universe, cache)
            .map(|digests| snapshot(&digests))
            .ok()
            .as_deref()
            != Some(plan.snapshot.as_str())
    {
        plan.reason("snapshot-mismatch", ".");
        plan.decision = "FULL".to_string();
        plan.keys.clear();
    }
    let names: Vec<_> = plan
        .keys
        .values()
        .map(|key| format!("{PASS_PREFIX}{key}"))
        .collect();
    let passes = cache_get_many(universe, &names);
    for test in &plan.affected {
        let hit = plan
            .keys
            .get(test)
            .and_then(|key| passes.get(&format!("{PASS_PREFIX}{key}")))
            .is_some_and(|value| is_fresh_pass(value, SCHEMA, today, options.ttl_days));
        if hit {
            plan.skippable.push(test.clone());
        } else {
            plan.run.push(test.clone());
        }
    }
    response(0, &plan.finish(), JsonFmt::Pretty)
}

enum OutcomeCommand<'a> {
    Record {
        today: &'a str,
        run: &'a str,
    },
    Report {
        today: &'a str,
        durations: Option<&'a str>,
        strict: bool,
    },
}

struct RunReports<'a> {
    plan: &'a str,
    junit: &'a [String],
    vitest_json: &'a [String],
    receipt: Option<&'a str>,
}

fn outcomes_run(
    universe: &Universe,
    base: &Path,
    reports: RunReports<'_>,
    cache: &ScanCacheContext,
    command: OutcomeCommand<'_>,
) -> CommandResult {
    let RunReports {
        plan,
        junit,
        vitest_json,
        receipt,
    } = reports;
    let today = match &command {
        OutcomeCommand::Record { today, .. } | OutcomeCommand::Report { today, .. } => *today,
    };
    let (plan, document) = read_plan(base, plan)?;
    let (format, paths) = if vitest_json.is_empty() {
        ("junit", junit)
    } else {
        ("vitest-json", vitest_json)
    };
    let texts = paths
        .iter()
        .map(|path| read_text_at(base, path))
        .collect::<Result<Vec<_>, _>>()?;
    let report_digests: Vec<String> = texts
        .iter()
        .map(|text| sha256_hex(text.as_bytes()))
        .collect();
    let receipt = receipt.map(|path| read_json_at(base, path).unwrap_or_else(|_| json!({})));
    let reports = parse_reports(&universe.root, &document, format, &texts, receipt.as_ref());
    let current = snapshot_digests(universe, cache)
        .ok()
        .map(|digests| snapshot(&digests));
    let assessment = evaluate_outcomes(
        &document,
        &reports,
        receipt.as_ref(),
        current.as_deref(),
        &report_digests,
        today,
    );
    match command {
        OutcomeCommand::Record { run, .. } => {
            if let Some(completed_day) = assessment.completed_day {
                let value = format!(
                    "{{\"day\":{},\"run\":{},\"schema\":\"{SCHEMA}\"}}",
                    crate::cmd_tests::py_json_str(completed_day),
                    crate::cmd_tests::py_json_str(run),
                );
                let entries = assessment
                    .recordable
                    .iter()
                    .map(|test| (format!("{PASS_PREFIX}{}", plan.keys[test]), value.clone()))
                    .collect();
                cache_put_many(universe, &entries);
            }
            response(
                0,
                &json!({
                    "recorded": assessment.recordable.len(),
                    "tests": assessment.recordable,
                    "diagnostics": assessment.diagnostics,
                }),
                JsonFmt::Default,
            )
        }
        OutcomeCommand::Report {
            durations, strict, ..
        } => {
            let durations = read_durations(base, durations)?;
            let mut passed = 0;
            let mut saved_seconds = 0.0;
            let mut would_skip_failed = Vec::new();
            let mut would_skip_not_run = Vec::new();
            for test in &plan.skippable {
                match reports.outcomes.get(test).map(String::as_str) {
                    Some("passed") => {
                        passed += 1;
                        saved_seconds += durations.get(test).copied().unwrap_or(0.0);
                    }
                    Some("failed") => would_skip_failed.push(test),
                    _ => would_skip_not_run.push(test),
                }
            }
            response(
                i32::from(strict && !assessment.strict_ok),
                &json!({
                    "saved_seconds": saved_seconds,
                    "uncacheable": count_reasons(&plan.uncacheable),
                    "unbounded": count_reasons(&plan.unbounded),
                    "would_skip": plan.skippable.len(),
                    "would_skip_failed": would_skip_failed,
                    "would_skip_not_run": would_skip_not_run,
                    "would_skip_passed": passed,
                    "diagnostics": assessment.diagnostics,
                }),
                JsonFmt::Pretty,
            )
        }
    }
}

fn read_durations(base: &Path, path: Option<&str>) -> Result<BTreeMap<String, f64>, String> {
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    let doc = read_json_at(base, path)?;
    let obj = doc
        .as_object()
        .ok_or_else(|| format!("{path}: durations are a JSON object of seconds by test file"))?;
    Ok(obj
        .iter()
        .filter_map(|(test, secs)| secs.as_f64().map(|secs| (test.clone(), secs)))
        .collect())
}

fn count_reasons(reasons: &BTreeMap<String, String>) -> BTreeMap<&str, usize> {
    let mut counts = BTreeMap::new();
    for reason in reasons.values() {
        *counts
            .entry(reason.split(':').next().unwrap_or(reason))
            .or_insert(0) += 1;
    }
    counts
}

fn pass_schema(value: &Value) -> Option<&str> {
    match value.as_object()?.get("schema") {
        None => Some("v1"),
        Some(Value::String(schema)) if schema == "v1" => Some("v1"),
        Some(Value::String(schema)) if schema == SCHEMA && value["run"].is_string() => Some(SCHEMA),
        _ => None,
    }
}

fn pass_is_within_ttl(value: &Value, today: &str, ttl_days: i64) -> bool {
    let Some(day) = value.get("day").and_then(Value::as_str) else {
        return false;
    };
    let (Some(today), Some(day)) = (date_to_jdn(today), date_to_jdn(day)) else {
        return false;
    };
    (0..=ttl_days).contains(&(today - day))
}

fn is_fresh_pass(value: &str, schema: &str, today: &str, ttl_days: i64) -> bool {
    serde_json::from_str::<Value>(value).is_ok_and(|value| {
        pass_schema(&value) == Some(schema) && pass_is_within_ttl(&value, today, ttl_days)
    })
}

fn import_passes(
    universe: &Universe,
    base: &Path,
    path: &str,
    today: &str,
    ttl_days: i64,
) -> CommandResult {
    let mut entries = BTreeMap::new();
    for line in read_lines(base, path)? {
        let Ok(row) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let (Some(key), Some(value)) = (row["k"].as_str(), row["v"].as_str()) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<Value>(value) else {
            continue;
        };
        let prefix = match pass_schema(&record) {
            Some(SCHEMA) if is_digest(key) => PASS_PREFIX,
            Some("v1") => LEGACY_PASS_PREFIX,
            _ => continue,
        };
        if pass_is_within_ttl(&record, today, ttl_days) {
            entries.insert(format!("{prefix}{key}"), value.to_string());
        }
    }
    cache_put_many(universe, &entries);
    response(0, &json!({"imported": entries.len()}), JsonFmt::Default)
}
