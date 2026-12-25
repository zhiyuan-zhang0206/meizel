mod budgets;
mod comments;
mod debt;
mod engine;
mod graph;
mod ledger;
mod manifest;
mod model;
mod policy;
mod py_ambient;
mod py_judge;
mod py_purity;
mod py_resolve;
mod py_scanner;
mod roles;
mod rule;
mod tables;
#[allow(dead_code)]
#[rustfmt::skip]
mod tables_gen;
mod ts_config;
mod ts_scanner;
mod universe;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rustc_hash::FxHashSet;

use crate::universe::Universe;

#[derive(Parser)]
#[command(
    name = "meizel-rs",
    about = "Fast parallel Rust AST & DAG engine for meizel"
)]
struct Cli {
    /// Repository root (default: cwd's git toplevel)
    #[arg(long, global = true)]
    repo: Option<PathBuf>,

    /// Worker threads for parsing (default: rayon automatic / up to CPU count)
    #[arg(long, global = true)]
    jobs: Option<usize>,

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
            let universe = Universe::from_repo(&root).map_err(|e| e.to_string())?;
            for (raw, target) in paths.iter().zip(targets.iter()) {
                if !target.is_empty()
                    && !universe.files.contains(target)
                    && !universe.dirs.contains(target)
                {
                    return Err(format!("{raw}: not a tracked file or directory"));
                }
            }
            let outcome =
                engine::run_check(&universe, &targets, only.as_ref(), limit, &budget_input)?;
            if let Some(ref fpath) = dump_facts {
                let data = serde_json::to_string(&outcome.facts_full).map_err(|e| e.to_string())?;
                std::fs::write(fpath, data)
                    .map_err(|e| format!("{}: cannot write facts dump: {e}", fpath.display()))?;
            }
            if dump_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&outcome.parity).map_err(|e| e.to_string())?
                );
            } else {
                for line in &outcome.stdout {
                    println!("{line}");
                }
                for line in &outcome.stderr {
                    eprintln!("{line}");
                }
            }
            Ok(outcome.exit_code)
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
