//! Observe a caller's command and write CI artifacts atomically.

use std::fs::{self, Metadata, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::cmd_tests::{JsonFmt, sha256_hex};
use crate::test_cache_v2::{BoundaryOptions, output_json};

pub(crate) fn write_artifact(path: &Path, contents: &str) -> Result<(), String> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".test-cache-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let error = || format!("{}: cannot write output", path.display());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Execution documents can carry values of policy-declared environment variables.
        options.mode(0o600);
    }
    let mut output = options.open(&temp).map_err(|_| error())?;
    let result = output.write_all(contents.as_bytes());
    drop(output);
    if result.and_then(|()| fs::rename(&temp, path)).is_err() {
        let _ = fs::remove_file(&temp);
        return Err(error());
    }
    Ok(())
}

pub(crate) fn write_document(path: &Path, document: &Value) -> Result<(), String> {
    write_artifact(
        path,
        &format!("{}\n", output_json(document, JsonFmt::Default)),
    )
}

pub(crate) fn dirty(root: &Path) -> Result<bool, String> {
    Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| !output.stdout.is_empty())
        .ok_or_else(|| "cannot read git worktree status".to_owned())
}

#[derive(clap::Args)]
pub(crate) struct ObserveOptions {
    #[command(flatten)]
    pub boundary: BoundaryOptions,
    #[arg(long)]
    junit: PathBuf,
    #[arg(long)]
    evidence_out: PathBuf,
    #[arg(long)]
    cwd: Option<PathBuf>,
    #[arg(last = true, required = true)]
    child: Vec<std::ffi::OsString>,
}

fn metadata(path: &Path) -> Result<Option<Metadata>, String> {
    fs::metadata(path)
        .map(Some)
        .or_else(|error| {
            if error.kind() == ErrorKind::NotFound {
                Ok(None)
            } else {
                Err(error)
            }
        })
        .map_err(|error| error.to_string())
}

fn same_report(left: &Metadata, right: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (left.dev(), left.ino(), left.ctime(), left.ctime_nsec())
            == (right.dev(), right.ino(), right.ctime(), right.ctime_nsec())
            && left.len() == right.len()
            && left.modified().ok() == right.modified().ok()
    }
    #[cfg(not(unix))]
    {
        left.len() == right.len() && left.modified().ok() == right.modified().ok()
    }
}

fn output_paths_distinct(junit: &Path, evidence: &Path) -> bool {
    if junit == evidence {
        return false;
    }
    match (fs::canonicalize(junit), fs::canonicalize(evidence)) {
        (Ok(junit), Ok(evidence)) => {
            if junit == evidence {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let (Ok(left), Ok(right)) = (fs::metadata(junit), fs::metadata(evidence)) {
                    return (left.dev(), left.ino()) != (right.dev(), right.ino());
                }
            }
            true
        }
        _ => true,
    }
}

pub(crate) fn observe(
    base: &Path,
    options: &ObserveOptions,
    capture: impl Fn() -> Result<Value, String>,
) -> i32 {
    let junit = base.join(&options.junit);
    let output = base.join(&options.evidence_out);
    let before = (|| {
        if !output_paths_distinct(&junit, &output) {
            return Err("JUnit and evidence paths must be distinct".to_owned());
        }
        match fs::remove_file(&output) {
            Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.to_string()),
            _ => {}
        }
        let previous = metadata(&junit)?;
        Ok((capture()?, previous))
    })();
    if let Err(error) = &before {
        eprintln!("meizel: warning: cannot capture before boundary: {error}");
    }
    let mut child = Command::new(&options.child[0]);
    child.args(&options.child[1..]);
    if let Some(cwd) = &options.cwd {
        child.current_dir(base.join(cwd));
    }
    let status = child.status();
    let code = match status {
        Ok(status) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
            }
            #[cfg(not(unix))]
            {
                status.code().unwrap_or(1)
            }
        }
        Err(error) => {
            eprintln!(
                "meizel: cannot start command: {}",
                options.child[0].to_string_lossy()
            );
            return if error.kind() == ErrorKind::NotFound {
                127
            } else {
                126
            };
        }
    };
    let day = crate::actual_today_utc();
    if let Ok((before, previous)) = before {
        let record = (|| {
            let signature = metadata(&junit)?
                .filter(|now| previous.as_ref().is_none_or(|old| !same_report(old, now)))
                .ok_or_else(|| "missing or unchanged JUnit report".to_owned())?;
            let after = capture()?;
            let bytes = fs::read(&junit).map_err(|error| error.to_string())?;
            if !metadata(&junit)?.is_some_and(|now| same_report(&signature, &now)) {
                return Err("JUnit report changed while observing it".to_owned());
            }
            write_document(
                &output,
                &json!({
                    "schema": "v2", "before": before, "after": after, "exit_code": code,
                    "completed_day": day, "report_digest": sha256_hex(&bytes), "junit": junit,
                }),
            )
        })();
        if let Err(error) = record {
            eprintln!("meizel: warning: cannot capture after boundary: {error}");
        }
    }
    code
}
