use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("meizel-cache-v2-{}-{count}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let repo = Self(root.canonicalize().unwrap());
        for (path, content) in files {
            repo.write(path, content);
        }
        for args in [
            &["init", "-q"][..],
            &["add", "."],
            &[
                "-c",
                "user.email=fixture@example.test",
                "-c",
                "user.name=Fixture",
                "commit",
                "-qm",
                "fixture",
            ],
        ] {
            let output = Command::new("git")
                .current_dir(&repo.0)
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
        repo
    }

    fn write(&self, path: &str, content: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn json(&self, path: &str, content: &Value) {
        self.write(path, &content.to_string());
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_meizel-rs"))
            .env("MEIZEL_TODAY", "2026-12-29")
            .arg("--repo")
            .arg(&self.0)
            .arg("test-cache")
            .args(args)
            .output()
            .unwrap()
    }

    fn call(&self, code: i32, args: &[&str]) -> Value {
        let result = self.run(args);
        assert_eq!(result.status.code(), Some(code), "{args:?} {result:?}");
        serde_json::from_slice(&result.stdout).unwrap()
    }

    fn plan(&self, args: &[&str]) -> Value {
        let mut command = vec![
            "plan",
            "--inventory",
            ".git/inventory.json",
            "--execution",
            ".git/execution.json",
        ];
        command.extend(args);
        self.call(0, &command)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pytest_plan_matches_python_golden_and_requires_fresh_receipt() {
    let test = "tests/test_café.py";
    let repo = Fixture::new(&[(test, "def test_one():\n    assert True\n")]);
    repo.json(
        ".git/inventory.json",
        &json!({
            "schema": "v2", "runner": "pytest", "package": ".", "config": null,
            "profile": "smoke", "files": [test],
        }),
    );
    repo.json(
        ".git/execution.json",
        &json!({
            "schema": "v2", "runner": "pytest", "package": ".", "config": null,
            "profile": "smoke", "runtime": {"pytest": "9.0.3", "python": "3.12.12"},
            "platform": "linux", "architecture": "aarch64", "dependency_identity": "image:試験",
            "lockfiles": [], "isolated": true, "deterministic": true,
            "environment": {"FOO": null, "BAR": ""},
        }),
    );
    let plan = repo.plan(&["--pytest-arg=-q"]);
    assert_eq!(plan["decision"], "SELECTED", "{plan}");
    assert_eq!(
        plan["invocation"],
        "f68fdfabe758ec7abef1fd83775d442da583dbf8a86e00636ed8f3774fb17a11"
    );
    let key = &plan["keys"][test];
    assert_eq!(
        key,
        "1110dbfc0306a02dafc7c7f5b7d9514939da87070e8914aecacddc1f970aa30b"
    );
    assert_eq!(plan["run"], json!([test]));
    repo.json(".git/plan.json", &plan);

    repo.json(
        ".git/legacy.jsonl",
        &json!({"k": key, "v": r#"{"day":"2026-12-29","run":"v1"}"#}),
    );
    assert_eq!(
        repo.call(0, &["import", ".git/legacy.jsonl"])["imported"],
        1
    );
    assert_eq!(repo.plan(&[])["skippable"], json!([]));

    let junit = format!(
        "<testsuite tests=\"1\">\r\n  <testcase file=\"{test}\" name=\"test_one\"/>\r\n</testsuite>\r\n"
    );
    repo.write(".git/report.xml", &junit);
    let record = &[
        "record",
        "--plan",
        ".git/plan.json",
        "--junit",
        ".git/report.xml",
    ];
    assert_eq!(
        repo.call(0, record),
        json!({
            "recorded": 0, "tests": [], "diagnostics": ["missing-receipt"],
        })
    );
    let mut command = record.to_vec();
    command.extend(["--receipt", ".git/receipt.json"]);
    let digest = format!("{:x}", Sha256::digest(junit.as_bytes()));
    repo.json(
        ".git/receipt.json",
        &json!({
            "schema": "v2", "plan_id": plan["plan_id"], "snapshot": plan["snapshot"],
            "invocation": plan["invocation"], "nonce": "fixture-once", "read_only": true,
            "mode": "selected", "attempted": [test], "exit_code": 0, "reports": [digest],
        }),
    );
    assert_eq!(
        repo.call(0, &command),
        json!({
            "recorded": 1, "tests": [test], "diagnostics": [],
        })
    );

    let hit = repo.plan(&[]);
    assert_eq!(hit["decision"], "SELECTED");
    assert_eq!(hit["run"], json!([]));
    assert_eq!(hit["skippable"], json!([test]));
    let row = repo.call(0, &["export"]);
    assert_eq!(&row["k"], key);
    assert_eq!(
        serde_json::from_str::<Value>(row["v"].as_str().unwrap()).unwrap()["schema"],
        "v2"
    );
    assert_eq!(repo.plan(&["--ttl-days=-1"])["run"], json!([test]));

    repo.write(test, "def test_one():\n    assert False\n");
    let stale = repo.call(0, &command);
    assert_eq!(stale["recorded"], 0);
    assert_eq!(stale["diagnostics"], json!(["snapshot-mismatch"]));
    let mut altered = plan;
    altered["invocation"] = json!("0".repeat(64));
    repo.json(".git/plan.json", &altered);
    let rejected = repo.run(&command);
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("plan_id"));
}

#[test]
fn vitest_scope_and_argv_are_bound_before_keys() {
    let test = "pkg/basic.test.ts";
    let repo = Fixture::new(&[
        (
            "pkg/package.json",
            r#"{"name":"fixture","devDependencies":{"vitest":"5.0.0"}}"#,
        ),
        (
            "pkg/vitest.config.ts",
            "export default {test: {globals: true}}\n",
        ),
        (test, "test('basic', () => {});\n"),
    ]);
    repo.json(
        ".git/inventory.json",
        &json!({
            "schema": "v2", "runner": "vitest", "package": "pkg", "config": "pkg/vitest.config.ts",
            "profile": "smoke", "files": [test],
        }),
    );
    repo.json(
        ".git/execution.json",
        &json!({
            "schema": "v2", "runner": "vitest", "package": "pkg", "config": "pkg/vitest.config.ts",
            "profile": "smoke", "runtime": {"node": "24.0.0", "vite": "8.0.0", "vitest": "5.0.0"},
            "platform": "linux", "architecture": "aarch64", "dependency_identity": "image:test",
            "lockfiles": [], "isolated": true, "deterministic": true, "environment": {},
        }),
    );
    let plan = repo.plan(&[
        "--runner",
        "vitest",
        "--runner-arg=run",
        "--runner-arg=--config",
        "--runner-arg=vitest.config.ts",
    ]);
    assert_eq!(plan["decision"], "SELECTED", "{plan}");
    assert_eq!(
        plan["invocation"],
        "c7c96e49ebe8fe17d0986c183d5dc074b6b1cd794dafad0ff1445c8f23c9774d"
    );
    assert_eq!(
        plan["keys"][test],
        "33c44eac4cc0e6af666e0b08cd567d7d3c7780a4bb9da46d2d7b905443fb082a"
    );
    assert_eq!(
        plan,
        repo.plan(&[
            "--runner",
            "vitest",
            "--package",
            "pkg",
            "--runner-arg=--config=./vitest.config.ts",
            "--runner-arg=--run",
        ])
    );

    let full = repo.plan(&[
        "--runner",
        "vitest",
        "--runner-arg=run",
        "--runner-arg=--testNamePattern=basic",
    ]);
    assert_eq!(full["decision"], "FULL");
    assert_eq!(full["keys"], json!({}));
    assert_eq!(
        full["reasons"],
        json!([{"code":"unsupported-runner-args","path":".","scope":"pkg"}])
    );

    repo.write(".git/subset.txt", "");
    let empty = repo.plan(&[
        "--runner",
        "vitest",
        "--runner-arg=run",
        "--tests-file",
        ".git/subset.txt",
    ]);
    assert_eq!(empty["decision"], "SKIP");
    assert_eq!(empty["affected"], json!([]));
    assert_eq!(empty["collected"], json!([test]));
}
