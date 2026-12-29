mod budgets;
mod cmd_comments;
mod cmd_debt;
mod cmd_facts;
mod cmd_policy;
mod cmd_query;
mod cmd_sync;
mod cmd_tests;
mod comments;
mod compact_bin;
mod debt;
mod engine;
mod graph;
mod ledger;
mod manifest;
mod model;
mod policy;
mod py_ambient;
mod py_json;
mod py_judge;
mod py_purity;
mod py_resolve;
mod py_scanner;
mod roles;
mod rule;
mod scan_cache;
mod tables;
#[allow(dead_code)]
#[rustfmt::skip]
mod tables_gen;
mod test_cache_v2;
mod test_dependencies;
mod test_outcomes;
mod ts_config;
mod ts_dependency_cache;
mod ts_scanner;
mod ts_workspace;
mod universe;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use rustc_hash::FxHashSet;

use crate::cmd_debt::DebtCmd;
use crate::cmd_query::ReachabilityOpts;
use crate::cmd_tests::TestsOpts;
use crate::test_cache_v2::{PlanOptions, TestCacheCmd};
use crate::universe::Universe;

#[derive(Parser)]
#[command(
    name = "meizel",
    version,
    about = "Fast parallel Rust AST & DAG engine for meizel"
)]
struct Cli {
    /// Repository root (default: cwd's git toplevel)
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    /// Worker threads for parsing (default: rayon automatic / up to CPU count)
    #[arg(long, global = true)]
    jobs: Option<usize>,

    /// Disable persistent scan cache
    #[arg(long = "no-cache", global = true)]
    no_cache: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Gate: fail on any violation
    Check {
        /// Report only diagnostics under these paths
        paths: Vec<String>,

        /// Additional budget snapshot JSON files
        #[arg(long = "budget-input")]
        budget_input: Vec<String>,

        /// Print at most this many diagnostics
        #[arg(long)]
        limit: Option<usize>,

        /// Judge only these changed files
        #[arg(long, num_args = 1..)]
        changed: Option<Vec<String>>,

        /// Emit machine-readable JSON parity summary on stdout
        #[arg(long = "dump-json")]
        dump_json: bool,

        /// Write sorted [src, line, kind, dst] facts JSON to this path
        #[arg(long = "dump-facts")]
        dump_facts: Option<PathBuf>,
    },
    /// Show a node's view of the graph
    Explain { path: String },
    /// Query files and TypeScript projects affected by changed paths
    Impacted {
        /// Select Python reverse-import closure (default)
        #[arg(long, conflicts_with = "lang")]
        python: bool,
        #[arg(long, value_parser = ["python", "typescript", "all"])]
        lang: Option<String>,
        /// Include dependencies from this Git revision
        #[arg(long)]
        base_ref: Option<String>,
        /// Emit the impact decision as JSON
        #[arg(long = "json")]
        as_json: bool,
        /// Changed repository paths
        paths: Vec<String>,
    },
    /// Query derived static/native test lanes and changed-file impacted tests
    Tests {
        #[arg(long, value_parser = ["python", "typescript", "all"], default_value = "python")]
        lang: String,
        #[arg(long, value_parser = ["static", "native"])]
        lane: Option<String>,
        #[arg(long, num_args = 0..)]
        changed: Option<Vec<String>>,
        #[arg(long = "changed-files")]
        changed_files: Option<String>,
        #[arg(long = "base-ref")]
        base_ref: Option<String>,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Maintain manifests
    Sync {
        #[arg(long)]
        prune: bool,
        #[arg(long)]
        declare: bool,
        paths: Vec<String>,
    },
    /// Reuse a test file's passing result while nothing it reads has changed
    #[command(name = "test-cache")]
    TestCache {
        #[command(subcommand)]
        mode: TestCacheSubcommand,
    },
    /// Generate manifests from current facts
    Bootstrap {
        #[arg(long)]
        out: PathBuf,
    },
    /// Manage the [comments] ratchet baseline and inspect remaining comment blocks
    Comments {
        #[command(subcommand)]
        mode: CommentsSubcommand,
    },
    /// Recorded locality debt (alone: a read-only summary)
    Debt {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        unowned: bool,
        #[command(subcommand)]
        mode: Option<DebtSubcommand>,
    },
    /// The allowance lists in meizel.policy.toml
    Policy {
        #[command(subcommand)]
        mode: PolicySubcommand,
    },
    /// File-line and directory-entry budgets
    Budgets {
        #[command(subcommand)]
        mode: BudgetsSubcommand,
    },
    /// Export resolved per-file facts as JSON
    Facts {
        #[arg(long, value_parser = ["python"])]
        lang: String,
        paths: Vec<String>,
        #[arg(long = "include-untracked")]
        include_untracked: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// The declared top-level packages and their copies
    Roles {
        #[command(subcommand)]
        mode: RolesSubcommand,
    },
    /// Reachability analysis: identify disconnected islands and fake-test-only islands from [roots]
    Reachability {
        paths: Vec<String>,
        #[arg(long = "json")]
        as_json: bool,
        #[arg(long)]
        check: bool,
        #[arg(long, num_args = 1..)]
        roots: Option<Vec<String>>,
        #[arg(long = "include-inits")]
        include_inits: bool,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Subcommand)]
enum TestCacheSubcommand {
    Plan {
        #[arg(long, default_value = "pytest", value_parser = ["pytest", "vitest"])]
        runner: String,
        #[arg(long)]
        package: Option<String>,
        #[arg(long, default_value = "static", value_parser = ["static", "native", "all"])]
        lane: String,
        #[arg(long)]
        tests_file: Option<String>,
        #[arg(long)]
        closures_file: Option<String>,
        #[arg(long, allow_hyphen_values = true, conflicts_with = "pytest_arg")]
        runner_arg: Vec<String>,
        #[arg(long, allow_hyphen_values = true)]
        pytest_arg: Vec<String>,
        #[arg(long)]
        inventory: Option<String>,
        #[arg(long)]
        execution: Option<String>,
        #[arg(long)]
        env: Vec<String>,
        #[arg(long = "ttl-days", allow_hyphen_values = true, default_value_t = 14)]
        ttl_days: i64,
    },
    Record {
        #[arg(long)]
        plan: String,
        #[arg(long, conflicts_with = "vitest_json")]
        junit: Vec<String>,
        #[arg(long)]
        vitest_json: Vec<String>,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long, default_value = "")]
        run: String,
    },
    Report {
        #[arg(long)]
        plan: String,
        #[arg(long, conflicts_with = "vitest_json")]
        junit: Vec<String>,
        #[arg(long)]
        vitest_json: Vec<String>,
        #[arg(long)]
        receipt: Option<String>,
        #[arg(long)]
        durations: Option<String>,
        #[arg(long)]
        strict: bool,
    },
    Export {
        #[arg(long = "ttl-days", allow_hyphen_values = true, default_value_t = 14)]
        ttl_days: i64,
    },
    Import {
        file: String,
        #[arg(long = "ttl-days", allow_hyphen_values = true, default_value_t = 14)]
        ttl_days: i64,
    },
    Prune {
        #[arg(long = "ttl-days", allow_hyphen_values = true, default_value_t = 14)]
        ttl_days: i64,
    },
}

#[derive(Subcommand)]
enum CommentsSubcommand {
    Record,
    Prune,
    Corpus {
        #[arg(long = "format", default_value = "jsonl", value_parser = ["jsonl", "markdown"])]
        output_format: String,
        #[arg(long = "path")]
        path_prefix: Option<String>,
    },
}

#[derive(Subcommand)]
enum DebtSubcommand {
    Record {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(long, default_value = "")]
        owner: String,
        #[arg(long, default_value = "")]
        until: String,
    },
    Prune,
    Resolve {
        #[arg(required = true)]
        paths: Vec<String>,
    },
    Carry {
        #[arg(long = "rename-target", default_values_t = Vec::<String>::new())]
        rename_target: Vec<String>,
        #[arg(long = "move-symbol", default_values_t = Vec::<String>::new())]
        move_symbol: Vec<String>,
        #[arg(long)]
        base: Option<String>,
    },
    Sites {
        #[arg(long)]
        code: String,
        #[arg(long = "target-prefix", default_values_t = Vec::<String>::new())]
        target_prefix: Vec<String>,
        #[arg(long = "json")]
        as_json: bool,
        paths: Vec<String>,
    },
    Propagation {
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
    Approved {
        #[arg(long = "json")]
        as_json: bool,
    },
    Diff {
        #[arg(long)]
        against: String,
        #[arg(long = "on-growth", value_parser = ["fail", "warn"])]
        on_growth: String,
        #[arg(long = "by-target")]
        by_target: bool,
        #[arg(long = "target-prefix", default_values_t = Vec::<String>::new())]
        target_prefix: Vec<String>,
        #[arg(long, default_value_t = 3)]
        depth: usize,
        #[arg(long = "symbol-moves-file")]
        symbol_moves_file: Option<String>,
        #[arg(long = "waive-if-changed", num_args = 1..)]
        waive_if_changed: Vec<String>,
    },
}

#[derive(Subcommand)]
enum PolicySubcommand {
    Diff {
        #[arg(long)]
        against: String,
    },
    Surface {
        #[arg(long)]
        against: String,
    },
    Show {
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Subcommand)]
enum BudgetsSubcommand {
    Check {
        paths: Vec<String>,
        #[arg(long = "changed", default_values_t = Vec::<String>::new())]
        changed: Vec<String>,
        #[arg(long = "changed-files")]
        changed_files: Option<String>,
        #[arg(long = "structure-dir", default_values_t = Vec::<String>::new())]
        structure_dir: Vec<String>,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Subcommand)]
enum RolesSubcommand {
    List {
        #[arg(required = true)]
        role_names: Vec<String>,
    },
    Projects,
    Check,
    Write,
}

fn relative_target(root: &Path, base: &Path, raw: &str) -> Result<String, String> {
    let joined = std::path::absolute(base.join(raw)).unwrap_or_else(|_| base.join(raw));
    let resolved = std::fs::canonicalize(&joined).unwrap_or_else(|_| joined.clone());
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rel = resolved
        .strip_prefix(&canon_root)
        .or_else(|_| joined.strip_prefix(root))
        .map_err(|_| format!("{raw}: outside the repository {}", root.display()))?;
    let s = rel.to_string_lossy().replace('\\', "/");
    Ok(if s == "." { String::new() } else { s })
}

fn lexical_changed_target(root: &Path, base: &Path, raw: &str) -> Result<String, String> {
    let base = std::fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    let absolute = std::path::absolute(base.join(raw)).map_err(|error| error.to_string())?;
    let mut path = PathBuf::new();
    for component in absolute.components() {
        if component == std::path::Component::ParentDir {
            path.pop();
        } else {
            path.push(component.as_os_str());
        }
    }
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let relative = path
        .strip_prefix(&root)
        .map_err(|_| format!("{raw}: outside the repository {}", root.display()))?;
    Ok(relative.to_string_lossy().replace('\\', "/"))
}

fn today_utc() -> String {
    if let Ok(override_day) = std::env::var("MEIZEL_TODAY")
        && !override_day.trim().is_empty()
    {
        return override_day.trim().to_string();
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn emit_tuple(res: (i32, Vec<String>, Vec<String>)) -> i32 {
    let (code, stdout, stderr) = res;
    for line in stdout {
        println!("{line}");
    }
    for line in stderr {
        eprintln!("{line}");
    }
    code
}

fn run() -> Result<i32, String> {
    let cli = Cli::parse();
    if let Some(jobs) = cli.jobs
        && jobs > 0
    {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build_global();
    }
    let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
    let base = match cli.repo.as_ref() {
        Some(p) => std::path::absolute(p).map_err(|e| format!("{}: {e}", p.display()))?,
        None => cwd,
    };
    let root = match cli.repo.as_ref() {
        Some(_) => base.clone(),
        None => Universe::git_toplevel(&base).map_err(|e| e.to_string())?,
    };
    let cache = scan_cache::ScanCacheContext::open(&root, cli.no_cache);

    // Fast paths that avoid spawning `git ls-files -z` when non-git or cache-satisfied.
    match &cli.command {
        Commands::Tests {
            lang,
            lane,
            changed,
            changed_files,
            base_ref,
            as_json,
        } => {
            let opts = TestsOpts {
                lang: lang.clone(),
                lane: lane.clone(),
                changed: changed.clone(),
                changed_files: changed_files.clone(),
                base_ref: base_ref.clone(),
                as_json: *as_json,
            };
            return Ok(emit_tuple(cmd_tests::run_tests_fast(
                &root, &base, &opts, &cache,
            )?));
        }
        Commands::Policy {
            mode: PolicySubcommand::Show { as_json },
        } => {
            return Ok(emit_tuple(cmd_policy::run_policy_show(&root, *as_json)?));
        }
        Commands::Check {
            paths,
            budget_input,
            limit,
            changed,
            dump_json,
            dump_facts,
        } if paths.is_empty()
            && changed.is_none()
            && limit.is_none()
            && budget_input.is_empty()
            && !*dump_json
            && dump_facts.is_none() =>
        {
            if let Some(hit) = engine::run_check_cached(&root, &cache) {
                return Ok(emit_tuple(hit));
            }
        }
        Commands::Facts {
            lang,
            paths,
            include_untracked,
            as_json,
        } if lang == "python"
            && paths.is_empty()
            && !*include_untracked
            && *as_json
            && cache.enabled =>
        {
            if let Some(output_json) = scan_cache::load_valid_facts_out(&cache, &root) {
                return Ok(emit_tuple((0, vec![output_json], Vec::new())));
            }
        }
        _ => {}
    }

    let include_untracked_facts = matches!(
        &cli.command,
        Commands::Facts {
            include_untracked: true,
            ..
        }
    );
    let universe = Universe::from_repo_with_untracked(&root, include_untracked_facts)
        .map_err(|e| e.to_string())?;

    match cli.command {
        Commands::Check {
            paths,
            budget_input,
            limit,
            changed,
            dump_json,
            dump_facts,
        } => {
            if changed.is_some() && !paths.is_empty() {
                return Err(
                    "--changed judges the files it names; it cannot be combined with paths"
                        .to_string(),
                );
            }
            let targets: Vec<String> = paths
                .iter()
                .map(|raw| relative_target(&root, &base, raw))
                .collect::<Result<_, _>>()?;
            let only: Option<FxHashSet<String>> = match changed {
                None => None,
                Some(list) => Some(
                    list.iter()
                        .map(|raw| relative_target(&root, &base, raw))
                        .collect::<Result<FxHashSet<_>, _>>()?,
                ),
            };
            for (raw, target) in paths.iter().zip(targets.iter()) {
                if !target.is_empty()
                    && !universe.files.contains(target)
                    && !universe.dirs.contains(target)
                {
                    return Err(format!("{raw}: not a tracked file or directory"));
                }
            }
            let outcome = engine::run_check_with_cache(
                &universe,
                &targets,
                only.as_ref(),
                limit,
                &budget_input,
                dump_json,
                dump_facts.is_some(),
                &cache,
            )?;
            if targets.is_empty()
                && only.is_none()
                && limit.is_none()
                && budget_input.is_empty()
                && !dump_json
                && dump_facts.is_none()
            {
                engine::save_check_cache(&universe, &outcome, &cache);
            }
            if let Some(ref fpath) = dump_facts {
                let data = serde_json::to_string(outcome.facts_full.as_deref().unwrap_or(&[]))
                    .map_err(|e| e.to_string())?;
                std::fs::write(fpath, data)
                    .map_err(|e| format!("{}: cannot write facts dump: {e}", fpath.display()))?;
            }
            if dump_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        outcome
                            .parity
                            .as_ref()
                            .ok_or_else(|| "missing parity summary".to_string())?
                    )
                    .map_err(|e| e.to_string())?
                );
                Ok(outcome.exit_code)
            } else {
                Ok(emit_tuple((
                    outcome.exit_code,
                    outcome.stdout,
                    outcome.stderr,
                )))
            }
        }
        Commands::Explain { path } => {
            let rel = relative_target(&root, &base, &path)?;
            println!("{}", cmd_query::run_explain(&universe, &rel)?);
            Ok(0)
        }
        Commands::Impacted {
            python: _,
            lang,
            base_ref,
            as_json,
            paths,
        } => {
            let language = lang.as_deref().unwrap_or("python");
            let text = universe.load_text("meizel.policy.toml").unwrap_or_default();
            let has_contracts = if text.contains("contract-edges") {
                let (parsed, problems) = policy::parse_policy_text(&text);
                !parsed.contract_edges.is_empty() || !problems.is_empty()
            } else {
                false
            };
            let snapshot_query =
                as_json || base_ref.is_some() || language != "python" || has_contracts;
            let target = if snapshot_query {
                lexical_changed_target
            } else {
                relative_target
            };
            let targets = paths
                .iter()
                .map(|raw| target(&root, &base, raw))
                .collect::<Result<Vec<_>, _>>()?;
            if snapshot_query {
                let result = test_dependencies::impacted_files(
                    &universe,
                    &targets,
                    language,
                    base_ref.as_deref(),
                    &cache,
                )?;
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string(&result).map_err(|e| e.to_string())?
                    );
                    return Ok(0);
                }
                if result.decision == "FULL" {
                    return Err(format!("cannot compute impacted files: {}", result.reason));
                }
                for path in result.files {
                    println!("{path}");
                }
                return Ok(0);
            }
            for item in cmd_query::run_impacted(&universe, &targets)? {
                println!("{item}");
            }
            Ok(0)
        }
        Commands::Tests { .. } => unreachable!("handled by fast path above"),
        Commands::Sync {
            prune,
            declare,
            paths,
        } => {
            if !(prune || declare) {
                return Err("sync needs --prune or --declare".to_string());
            }
            if !paths.is_empty() && !declare {
                return Err("paths narrow --declare only".to_string());
            }
            let targets = if paths.is_empty() {
                None
            } else {
                Some(
                    paths
                        .iter()
                        .map(|raw| relative_target(&root, &base, raw))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
            Ok(emit_tuple(cmd_sync::run_sync(
                &universe,
                targets.as_deref(),
                declare,
            )?))
        }
        Commands::TestCache { mode } => {
            let cmd = match mode {
                TestCacheSubcommand::Plan {
                    runner,
                    package,
                    lane,
                    tests_file,
                    closures_file,
                    runner_arg,
                    pytest_arg,
                    inventory,
                    execution,
                    env,
                    ttl_days,
                } => {
                    if runner != "pytest" && !pytest_arg.is_empty() {
                        return Err("--pytest-arg requires the pytest runner".to_string());
                    }
                    TestCacheCmd::Plan(PlanOptions {
                        runner,
                        package,
                        lane,
                        tests_file,
                        closures_file,
                        args: if pytest_arg.is_empty() {
                            runner_arg
                        } else {
                            pytest_arg
                        },
                        inventory,
                        execution,
                        env,
                        ttl_days,
                    })
                }
                TestCacheSubcommand::Record {
                    plan,
                    junit,
                    vitest_json,
                    receipt,
                    run,
                } => TestCacheCmd::Record {
                    plan,
                    junit,
                    vitest_json,
                    receipt,
                    run,
                },
                TestCacheSubcommand::Report {
                    plan,
                    junit,
                    vitest_json,
                    receipt,
                    durations,
                    strict,
                } => TestCacheCmd::Report {
                    plan,
                    junit,
                    vitest_json,
                    receipt,
                    durations,
                    strict,
                },
                TestCacheSubcommand::Export { ttl_days } => TestCacheCmd::Export { ttl_days },
                TestCacheSubcommand::Import { file, ttl_days } => {
                    TestCacheCmd::Import { file, ttl_days }
                }
                TestCacheSubcommand::Prune { ttl_days } => TestCacheCmd::Prune { ttl_days },
            };
            Ok(emit_tuple(test_cache_v2::run(
                &universe,
                &base,
                &cmd,
                &today_utc(),
                &cache,
            )?))
        }
        Commands::Bootstrap { out } => {
            let out_dir = if out.is_absolute() {
                out
            } else {
                base.join(out)
            };
            println!("{}", cmd_sync::run_bootstrap(&universe, &out_dir)?);
            Ok(0)
        }
        Commands::Comments { mode } => {
            let (m, fmt, prefix) = match mode {
                CommentsSubcommand::Record => ("record", "jsonl".to_string(), None),
                CommentsSubcommand::Prune => ("prune", "jsonl".to_string(), None),
                CommentsSubcommand::Corpus {
                    output_format,
                    path_prefix,
                } => ("corpus", output_format, path_prefix),
            };
            Ok(emit_tuple(cmd_comments::run_comments(
                &universe,
                m,
                &fmt,
                prefix.as_deref(),
            )?))
        }
        Commands::Debt {
            json,
            unowned,
            mode,
        } => {
            if !matches!(mode, None | Some(DebtSubcommand::Propagation { .. })) {
                for (flag, asked) in [("json", json), ("unowned", unowned)] {
                    if asked {
                        return Err(format!(
                            "--{flag} belongs to the summary: `meizel debt --{flag}`"
                        ));
                    }
                }
            }
            let cmd = match mode {
                None => DebtCmd::Summary {
                    as_json: json,
                    unowned,
                },
                Some(DebtSubcommand::Record {
                    paths,
                    owner,
                    until,
                }) => {
                    let rels = paths
                        .iter()
                        .map(|raw| relative_target(&root, &base, raw))
                        .collect::<Result<Vec<_>, _>>()?;
                    DebtCmd::Record {
                        paths: rels,
                        owner,
                        until,
                    }
                }
                Some(DebtSubcommand::Prune) => DebtCmd::Prune,
                Some(DebtSubcommand::Resolve { paths }) => {
                    let rels = paths
                        .iter()
                        .map(|raw| relative_target(&root, &base, raw))
                        .collect::<Result<Vec<_>, _>>()?;
                    DebtCmd::Resolve { paths: rels }
                }
                Some(DebtSubcommand::Carry {
                    rename_target,
                    move_symbol,
                    base: base_ref,
                }) => DebtCmd::Carry {
                    rename_target,
                    move_symbol,
                    base: base_ref,
                },
                Some(DebtSubcommand::Sites {
                    code,
                    target_prefix,
                    as_json,
                    paths,
                }) => {
                    let rels = paths
                        .iter()
                        .map(|raw| relative_target(&root, &base, raw))
                        .collect::<Result<Vec<_>, _>>()?;
                    DebtCmd::Sites {
                        code,
                        target_prefix,
                        as_json,
                        paths: rels,
                    }
                }
                Some(DebtSubcommand::Propagation { top }) => DebtCmd::Propagation { top },
                Some(DebtSubcommand::Approved { as_json }) => DebtCmd::Approved { as_json },
                Some(DebtSubcommand::Diff {
                    against,
                    on_growth,
                    by_target,
                    target_prefix,
                    depth,
                    symbol_moves_file,
                    waive_if_changed,
                }) => DebtCmd::Diff {
                    against,
                    on_growth,
                    by_target,
                    target_prefix,
                    depth,
                    symbol_moves_file,
                    waive_if_changed,
                },
            };
            let today = today_utc();
            Ok(emit_tuple(cmd_debt::run_debt(
                &universe, &base, &cmd, &today,
            )?))
        }
        Commands::Policy { mode } => {
            let (m, against) = match mode {
                PolicySubcommand::Diff { against } => ("diff", against),
                PolicySubcommand::Surface { against } => ("surface", against),
                PolicySubcommand::Show { .. } => unreachable!("handled by fast path above"),
            };
            Ok(emit_tuple(cmd_policy::run_policy(&universe, m, &against)?))
        }
        Commands::Budgets { mode } => match mode {
            BudgetsSubcommand::Check {
                paths,
                changed,
                changed_files,
                structure_dir,
                as_json,
            } => {
                let mut changed_raw = changed;
                if let Some(cf) = changed_files {
                    let text = std::fs::read_to_string(base.join(&cf))
                        .map_err(|e| format!("{cf}: cannot read changed-files list: {e}"))?;
                    for line in text.lines() {
                        let t = line.trim();
                        if !t.is_empty() {
                            changed_raw.push(t.to_string());
                        }
                    }
                }
                let changed_set: FxHashSet<String> = changed_raw
                    .iter()
                    .map(|raw| relative_target(&root, &base, raw))
                    .collect::<Result<_, _>>()?;
                Ok(emit_tuple(budgets::run_budgets_check(
                    &universe,
                    &base,
                    &paths,
                    &changed_set,
                    &structure_dir,
                    as_json,
                )?))
            }
        },
        Commands::Facts {
            lang,
            paths,
            include_untracked,
            as_json,
        } => {
            let targets: Vec<String> = paths
                .iter()
                .map(|raw| relative_target(&root, &base, raw))
                .collect::<Result<_, _>>()?;
            Ok(emit_tuple(cmd_facts::run_facts(
                &universe,
                &lang,
                &targets,
                as_json,
                include_untracked,
                &cache,
            )?))
        }
        Commands::Roles { mode } => {
            let (m, names) = match mode {
                RolesSubcommand::List { role_names } => ("list", role_names),
                RolesSubcommand::Projects => ("projects", Vec::new()),
                RolesSubcommand::Check => ("check", Vec::new()),
                RolesSubcommand::Write => ("write", Vec::new()),
            };
            Ok(emit_tuple(roles::run_roles_cmd(&universe, m, &names)?))
        }
        Commands::Reachability {
            paths,
            as_json,
            check,
            roots,
            include_inits,
            limit,
        } => {
            let targets = paths
                .iter()
                .map(|raw| relative_target(&root, &base, raw))
                .collect::<Result<Vec<_>, _>>()?;
            let opts = ReachabilityOpts {
                targets,
                as_json,
                check,
                roots,
                include_inits,
                limit,
            };
            Ok(emit_tuple(cmd_query::run_reachability(&universe, &opts)?))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code as u8),
        Err(msg) => {
            eprintln!("meizel: {msg}");
            ExitCode::from(2)
        }
    }
}
