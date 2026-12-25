use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_meizel-rs")
}

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("meizel-rs-test-{}-{name}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for (rel, content) in files {
            let full = dir.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }
        run_git(&dir, &["init", "-q"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test"]);
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "init"]);
        Self(dir)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(bin_path())
            .arg("--repo")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

#[test]
fn conforming_python_repo_passes() {
    let repo = TempRepo::new(
        "clean-py",
        &[
            ("pkg/__init__.py", ""),
            ("pkg/a.py", "from pkg import b\n"),
            ("pkg/b.py", "VALUE = 1\n"),
            (
                "pkg/meizel.toml",
                "exports = [\"a.py\"]\n\n[uses]\n\"a.py\" = [\"b.py\"]\n",
            ),
            ("app/__init__.py", ""),
            ("app/run.py", "from pkg import a\n"),
            ("meizel.toml", "[uses]\n\"app\" = [\"pkg\"]\n"),
        ],
    );
    let out = repo.run(&["check"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("meizel: ok (2 fact edges, 2 manifests)"));
}

#[test]
fn python_undeclared_edge_limit_and_unknown_path() {
    let repo = TempRepo::new(
        "edge-py",
        &[
            ("pkg/__init__.py", ""),
            ("pkg/a.py", "from pkg import b\n"),
            ("pkg/b.py", "VALUE = 1\n"),
            ("app/__init__.py", ""),
            ("app/run.py", "from pkg import a\n"),
        ],
    );
    let full = repo.run(&["check"]);
    assert_eq!(full.status.code(), Some(1));
    let full_out = String::from_utf8_lossy(&full.stdout);
    assert!(full_out.contains("[undeclared-edge]"));
    assert!(full_out.contains("[not-exported]"));

    let out = repo.run(&["check", "--limit", "1"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stdout.matches(": [").count(), 1);
    assert!(stderr.contains("2 not shown"));

    let bad = repo.run(&["check", "nowhere"]);
    assert_eq!(bad.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&bad.stderr),
        "meizel: nowhere: not a tracked file or directory\n"
    );
}

#[test]
fn python_ambient_restricted_and_purity() {
    let repo = TempRepo::new(
        "ambient-py",
        &[
            ("pkg/__init__.py", ""),
            (
                "pkg/a.py",
                "import importlib\nimport os\nimport time\nCACHE = {}\n\ndef f(x: str) -> float:\n    importlib.import_module(x)\n    _ = os.environ.get('X')\n    _ = eval('1+1')\n    return time.time()\n",
            ),
            ("pkg/meizel.toml", "purity = \"strict\"\n"),
        ],
    );
    let out = repo.run(&["check"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[restricted-python]"));
    assert!(stdout.contains("[impure-call] impure environment access `os.environ`"));
    assert!(stdout.contains("[impure-call] impure call `time.time`"));
}

#[test]
fn approved_budget_stale_approval_and_debt_ratchet() {
    let repo = TempRepo::new(
        "budget-debt",
        &[
            (
                "meizel.policy.toml",
                "[injected-calls]\n\"max-sites\" = [\"1\"]\n\n[injected-calls.sites]\n\"pkg/a.py#f#p.read_text\" = \"inj\"\n\"pkg/a.py#g#q.read_text\" = \"inj\"\n\"pkg/a.py#missing#r.read_text\" = \"stale\"\n",
            ),
            ("pkg/__init__.py", ""),
            (
                "pkg/a.py",
                "from pkg import b\n\ndef f(p) -> str:\n    return p.read_text()\n\ndef g(q) -> str:\n    return q.read_text()\n",
            ),
            ("pkg/b.py", "VALUE = 1\n"),
            (
                "pkg/meizel.toml",
                "purity = \"strict\"\n\n[debt.\"undeclared-edge\"]\n\"pkg/b.py -> pkg/a.py\" = 1\n",
            ),
        ],
    );
    let out = repo.run(&["check"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[approved-budget]"));
    assert!(stdout.contains("[stale-approval]"));
    assert!(stdout.contains("[bare-debt]"));
    assert!(stdout.contains("[debt-paid]"));
    assert!(stdout.contains("[undeclared-edge]"));
}

#[test]
fn directory_budget_attention_is_reported() {
    let mut files: Vec<(String, String)> = vec![
        (
            "meizel.toml".to_string(),
            "[roles]\napplication = [\"app\"]\n".to_string(),
        ),
        ("app/__init__.py".to_string(), String::new()),
    ];
    for i in 0..21 {
        files.push((format!("app/f{i:02}.py"), format!("X = {i}\n")));
    }
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let repo = TempRepo::new("dir-budget", &refs);
    let out = repo.run(&["check", "--changed", "app/f00.py"]);
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("changed budgets with <=10% remaining (report only)"));
    assert!(stderr.contains("| directory-entries | app | 22 | 20 | -2 | **yes** | 1:source |"));
}

#[test]
fn manifest_cycle_and_typescript_rules() {
    let cycle = TempRepo::new(
        "cycle",
        &[
            ("a/__init__.py", ""),
            ("a/m.py", "from b import m\n"),
            ("a/meizel.toml", "exports = [\"m.py\"]\n"),
            ("b/__init__.py", ""),
            ("b/m.py", "from a import m\n"),
            ("b/meizel.toml", "exports = [\"m.py\"]\n"),
            ("meizel.toml", "[uses]\n\"a\" = [\"b\"]\n\"b\" = [\"a\"]\n"),
        ],
    );
    let cyc_out = cycle.run(&["check"]);
    assert_eq!(cyc_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&cyc_out.stdout).contains("[manifest-cycle]"));

    let ts = TempRepo::new(
        "ts-rules",
        &[
            (
                "meizel.policy.toml",
                "[languages]\nenabled = [\"typescript\"]\n",
            ),
            (
                "ui/tsconfig.json",
                "{\"compilerOptions\":{\"target\":\"ES2022\",\"module\":\"ESNext\",\"moduleResolution\":\"bundler\"}}\n",
            ),
            (
                "ui/a.ts",
                "import { helper } from \"./b\";\nexport function read(area: \"localStorage\" | \"sessionStorage\", key: string) {\n  const ok = window[area];\n  const bad = window[key];\n  const addr = window.location.search;\n  const e = eval(\"1\");\n  return { ok, bad, addr, e, h: helper() };\n}\n",
            ),
            (
                "ui/b.ts",
                "export function helper(): number { return 1; }\n",
            ),
            ("ui/meizel.toml", "purity = \"strict\"\n"),
        ],
    );
    let ts_out = ts.run(&["check"]);
    assert_eq!(ts_out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&ts_out.stdout);
    assert!(stdout.contains("[undeclared-edge] ui/a.ts -> ui/b.ts"));
    assert!(stdout.contains("dynamic global key 'key'"));
    assert!(!stdout.contains("dynamic global key 'area'"));
    assert!(stdout.contains("`read` performs an effectful operation `window`"));
    assert!(stdout.contains("eval of source text"));
}
