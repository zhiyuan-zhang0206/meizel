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

#[test]
fn non_git_tests_lane_works_outside_and_nested_in_git_repo() {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let outside =
        std::env::temp_dir().join(format!("meizel-rs-nongit-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(outside.join("tests")).unwrap();
    fs::write(
        outside.join("tests/test_sample.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    let out = Command::new(bin_path())
        .args(["--repo"])
        .arg(&outside)
        .args(["tests", "--lane", "static", "--json"])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&outside);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["lane"], "static");
    assert_eq!(val["count"], 1);
    assert_eq!(val["tests"], serde_json::json!(["tests/test_sample.py"]));

    // Also verify a non-git directory nested inside a parent git checkout.
    let parent = TempRepo::new("parent-git", &[("README.md", "hi\n")]);
    let nested = parent.0.join("nested_nongit");
    fs::create_dir_all(nested.join("tests")).unwrap();
    fs::write(
        nested.join("tests/test_nested.py"),
        "def test_nested():\n    assert True\n",
    )
    .unwrap();
    let nested_out = Command::new(bin_path())
        .arg("--repo")
        .arg(&nested)
        .args(["tests", "--lane", "static", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        nested_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&nested_out.stderr)
    );
    let nested_val: serde_json::Value = serde_json::from_slice(&nested_out.stdout).unwrap();
    assert_eq!(
        nested_val["tests"],
        serde_json::json!(["tests/test_nested.py"])
    );
}

#[test]
fn persistent_scan_cache_invalidates_corrupts_and_honors_no_cache() {
    let repo = TempRepo::new(
        "scan-cache",
        &[
            (
                "meizel.toml",
                "[roles]\napplication = [\"pkg\"]\ntests = [\"tests\"]\n[uses]\n\"tests\" = [\"pkg\"]\n",
            ),
            ("pkg/__init__.py", ""),
            ("pkg/meizel.toml", "exports = [\"a.py\"]\n"),
            ("pkg/a.py", "def value() -> int:\n    return 1\n"),
            (
                "tests/test_a.py",
                "from pkg.a import value\ndef test_v() -> None:\n    assert value() == 1\n",
            ),
        ],
    );
    let cache_dir = repo.0.join(".git/meizel-rs-cache-v1");

    // --no-cache creates no cache directory.
    let nc = repo.run(&["--no-cache", "check"]);
    assert_eq!(nc.status.code(), Some(0));
    assert!(!cache_dir.exists());

    // Cold run creates cache files; warm run matches byte-for-byte.
    let cold_check = repo.run(&["check"]);
    assert_eq!(cold_check.status.code(), Some(0));
    assert!(cache_dir.join("check.json").is_file());
    assert!(cache_dir.join("scans.json").is_file());
    let warm_check = repo.run(&["check"]);
    assert_eq!(warm_check.stdout, cold_check.stdout);
    assert_eq!(warm_check.stderr, cold_check.stderr);
    assert_eq!(warm_check.status.code(), Some(0));

    let cold_facts = repo.run(&["facts", "--lang", "python", "--json"]);
    assert_eq!(cold_facts.status.code(), Some(0));
    assert!(cache_dir.join("facts-out.json").is_file());
    let warm_facts = repo.run(&["facts", "--lang", "python", "--json"]);
    assert_eq!(warm_facts.stdout, cold_facts.stdout);

    let cold_lanes = repo.run(&["tests", "--lane", "static", "--json"]);
    assert_eq!(cold_lanes.status.code(), Some(0));
    assert!(cache_dir.join("lanes.json").is_file());
    let warm_lanes = repo.run(&["tests", "--lane", "static", "--json"]);
    assert_eq!(warm_lanes.stdout, cold_lanes.stdout);

    // Corrupted cache files are ignored and rebuilt.
    for name in ["check.json", "facts-out.json", "scans.json", "lanes.json"] {
        fs::write(cache_dir.join(name), b"{corrupt garbage").unwrap();
    }
    assert_eq!(repo.run(&["check"]).status.code(), Some(0));
    assert_eq!(
        repo.run(&["facts", "--lang", "python", "--json"]).stdout,
        cold_facts.stdout
    );
    assert_eq!(
        repo.run(&["tests", "--lane", "static", "--json"]).stdout,
        cold_lanes.stdout
    );

    // Same-length modification invalidates check and facts caches.
    fs::write(
        repo.0.join("pkg/a.py"),
        "def valuf() -> int:\n    return 2\n",
    )
    .unwrap();
    let after_mod = repo.run(&["facts", "--lang", "python", "--json"]);
    assert_eq!(after_mod.status.code(), Some(0));
    let mod_check = repo.run(&["check"]);
    assert_eq!(mod_check.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&mod_check.stdout),
        String::from_utf8_lossy(&cold_check.stdout)
    );

    // Newly added file invalidates lanes and check caches.
    fs::write(
        repo.0.join("tests/test_b.py"),
        "def test_b() -> None:\n    assert True\n",
    )
    .unwrap();
    let lanes_added = repo.run(&["tests", "--lane", "static", "--json"]);
    let lanes_val: serde_json::Value = serde_json::from_slice(&lanes_added.stdout).unwrap();
    assert_eq!(lanes_val["count"], 2);
    let check_added = repo.run(&["check"]);
    assert!(String::from_utf8_lossy(&check_added.stderr).contains("untracked"));

    // Deleting the added file returns lanes to count 1.
    fs::remove_file(repo.0.join("tests/test_b.py")).unwrap();
    let lanes_deleted = repo.run(&["tests", "--lane", "static", "--json"]);
    let lanes_del_val: serde_json::Value = serde_json::from_slice(&lanes_deleted.stdout).unwrap();
    assert_eq!(lanes_del_val["count"], 1);
}

#[test]
fn policy_show_budgets_check_and_facts_error_contracts() {
    let repo = TempRepo::new(
        "new-clis",
        &[
            (
                "meizel.policy.toml",
                "[sections.custom-rule]\nallow = \"reasons\"\n\n[custom-rule.allow]\n\"pkg/a.py\" = \"demo\"\n",
            ),
            ("meizel.toml", "[roles]\napplication = [\"pkg\"]\n"),
            ("pkg/__init__.py", ""),
            (
                "pkg/a.py",
                "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    pass\n",
            ),
        ],
    );
    let policy_out = repo.run(&["policy", "show", "--json"]);
    assert_eq!(policy_out.status.code(), Some(0));
    let policy_val: serde_json::Value = serde_json::from_slice(&policy_out.stdout).unwrap();
    assert_eq!(policy_val["present"], true);
    assert_eq!(policy_val["sections"]["custom-rule"]["allow"], "reasons");
    assert_eq!(
        policy_val["listed"]["custom-rule"]["allow"]["pkg/a.py"],
        "demo"
    );

    let budgets_out = repo.run(&["budgets", "check", "--json"]);
    assert_eq!(budgets_out.status.code(), Some(0));
    let budgets_val: serde_json::Value = serde_json::from_slice(&budgets_out.stdout).unwrap();
    assert_eq!(budgets_val["ok"], true);
    assert_eq!(budgets_val["hard_ceiling"], 1000);
    assert_eq!(budgets_val["directory_ceiling"], 20);
    assert_eq!(budgets_val["tracked_directories"]["pkg"], 2);

    let facts_out = repo.run(&["facts", "--lang", "python", "--json"]);
    assert_eq!(facts_out.status.code(), Some(0));
    let facts_val: serde_json::Value = serde_json::from_slice(&facts_out.stdout).unwrap();
    assert_eq!(facts_val["lang"], "python");
    assert_eq!(facts_val["type_checking"].as_array().unwrap().len(), 1);
    assert_eq!(facts_val["type_checking"][0]["path"], "pkg/a.py");
    assert_eq!(facts_val["type_checking"][0]["line"], 2);
    assert_eq!(facts_val["type_checking"][0]["allowed"], false);

    // Malformed policy fails crisply with exit code 2.
    fs::write(repo.0.join("meizel.policy.toml"), "[unknown-table]\n").unwrap();
    let bad_policy = repo.run(&["policy", "show", "--json"]);
    assert_eq!(bad_policy.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_policy.stderr).contains("unknown table"));
    let bad_facts = repo.run(&["facts", "--lang", "python", "--json"]);
    assert_eq!(bad_facts.status.code(), Some(2));
}

#[test]
fn scan_cache_is_isolated_per_git_worktree() {
    let repo = TempRepo::new(
        "worktree-cache",
        &[
            (
                "meizel.toml",
                "[roles]\napplication = [\"pkg\"]\ntests = [\"tests\"]\n[uses]\n\"tests\" = [\"pkg\"]\n",
            ),
            ("pkg/__init__.py", ""),
            ("pkg/meizel.toml", "exports = [\"a.py\"]\n"),
            ("pkg/a.py", "VALUE = 1\n"),
            (
                "tests/test_a.py",
                "from pkg.a import VALUE\ndef test_v() -> None:\n    assert VALUE == 1\n",
            ),
        ],
    );
    let wt_dir = repo.0.parent().unwrap().join(format!(
        "meizel-rs-wt-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&wt_dir);
    run_git(
        &repo.0,
        &[
            "worktree",
            "add",
            "--detach",
            wt_dir.to_str().unwrap(),
            "HEAD",
        ],
    );

    struct WorktreeGuard<'a> {
        repo_root: &'a Path,
        wt_dir: PathBuf,
    }
    impl Drop for WorktreeGuard<'_> {
        fn drop(&mut self) {
            let _ = Command::new("git")
                .current_dir(self.repo_root)
                .args([
                    "worktree",
                    "remove",
                    "--force",
                    self.wt_dir.to_str().unwrap(),
                ])
                .output();
            let _ = fs::remove_dir_all(&self.wt_dir);
        }
    }
    let wt_guard = WorktreeGuard {
        repo_root: &repo.0,
        wt_dir: wt_dir.clone(),
    };

    let main_cache = repo.0.join(".git/meizel-rs-cache-v1");
    let wt_git_dir = {
        let dot_git = fs::read_to_string(wt_dir.join(".git")).unwrap();
        let raw = dot_git
            .lines()
            .next()
            .unwrap()
            .strip_prefix("gitdir:")
            .unwrap()
            .trim();
        let p = PathBuf::from(raw);
        if p.is_absolute() { p } else { wt_dir.join(p) }
    };
    let wt_cache = wt_git_dir.join("meizel-rs-cache-v1");
    assert_ne!(main_cache, wt_cache);

    let run_in = |dir: &Path, args: &[&str]| {
        Command::new(bin_path())
            .arg("--repo")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
    };

    // Populate both worktree caches independently.
    assert_eq!(run_in(&repo.0, &["check"]).status.code(), Some(0));
    assert_eq!(
        run_in(&repo.0, &["tests", "--lane", "static", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_in(&repo.0, &["facts", "--lang", "python", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert!(main_cache.join("check.json").is_file());
    assert!(main_cache.join("lanes.json").is_file());
    assert!(main_cache.join("facts-out.json").is_file());
    assert!(!wt_cache.exists());

    // Snapshot main checkout cache bytes before running anything in the linked worktree.
    let main_check_before = fs::read(main_cache.join("check.json")).unwrap();
    let main_lanes_before = fs::read(main_cache.join("lanes.json")).unwrap();
    let main_facts_before = fs::read(main_cache.join("facts-out.json")).unwrap();

    assert_eq!(run_in(&wt_dir, &["check"]).status.code(), Some(0));
    assert_eq!(
        run_in(&wt_dir, &["tests", "--lane", "static", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_in(&wt_dir, &["facts", "--lang", "python", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert!(wt_cache.join("check.json").is_file());
    assert!(wt_cache.join("lanes.json").is_file());
    assert!(wt_cache.join("facts-out.json").is_file());

    // Diverge linked worktree and re-run commands inside it.
    fs::write(
        wt_dir.join("tests/test_wt_only.py"),
        "def test_wt() -> None:\n    assert True\n",
    )
    .unwrap();
    let wt_lanes = run_in(&wt_dir, &["tests", "--lane", "static", "--json"]);
    let wt_val: serde_json::Value = serde_json::from_slice(&wt_lanes.stdout).unwrap();
    assert_eq!(wt_val["count"], 2);
    assert_eq!(run_in(&wt_dir, &["check"]).status.code(), Some(0));
    assert_eq!(
        run_in(&wt_dir, &["facts", "--lang", "python", "--json"])
            .status
            .code(),
        Some(0)
    );

    // Linked worktree never modified main checkout's cache files (exact bytes).
    assert_eq!(
        fs::read(main_cache.join("check.json")).unwrap(),
        main_check_before
    );
    assert_eq!(
        fs::read(main_cache.join("lanes.json")).unwrap(),
        main_lanes_before
    );
    assert_eq!(
        fs::read(main_cache.join("facts-out.json")).unwrap(),
        main_facts_before
    );

    // Snapshot linked worktree cache bytes, then re-run in main checkout.
    let wt_lanes_before = fs::read(wt_cache.join("lanes.json")).unwrap();
    let main_lanes = run_in(&repo.0, &["tests", "--lane", "static", "--json"]);
    let main_val: serde_json::Value = serde_json::from_slice(&main_lanes.stdout).unwrap();
    assert_eq!(main_val["count"], 1);
    assert_eq!(
        fs::read(wt_cache.join("lanes.json")).unwrap(),
        wt_lanes_before
    );

    let main_cached: serde_json::Value =
        serde_json::from_slice(&fs::read(main_cache.join("lanes.json")).unwrap()).unwrap();
    let wt_cached: serde_json::Value =
        serde_json::from_slice(&fs::read(wt_cache.join("lanes.json")).unwrap()).unwrap();
    assert_eq!(
        main_cached["static_tests"],
        serde_json::json!(["tests/test_a.py"])
    );
    assert_eq!(
        wt_cached["static_tests"],
        serde_json::json!(["tests/test_a.py", "tests/test_wt_only.py"])
    );

    drop(wt_guard);
    assert!(!wt_cache.exists());
}
