"""Exercise the native CI commands through subprocesses and their exchanged artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from meizel.entry import main
from meizel.tests.synthetic import RepoFactory, commit, git

PYTEST_A = "tests/test_a.py"
PYTEST_B = "tests/test_b.py"


def _commands() -> list[list[str]]:
    python = [sys.executable, str(Path(__file__).resolve())]
    binary = os.environ.get("MEIZEL_RS_BIN")
    return [python, [binary]] if binary else [python]


def _fixture_environment() -> dict[str, str]:
    return {
        **os.environ,
        "MEIZEL_ENGINE": "python",
        "RAYON_NUM_THREADS": "1",
        "PYTHONPATH": str(Path(__file__).resolve().parents[2]),
    }


@pytest.mark.parametrize("runner", ["pytest", "vitest"])
def test_ci_artifacts_round_trip_across_engines(  # noqa: PLR0915
    make_repo: RepoFactory, tmp_path: Path, runner: str
) -> None:
    if runner == "pytest":
        package, config, lock = ".", "pyproject.toml", "uv.lock"
        files = [PYTEST_A, PYTEST_B]
        runtime = ["python=3.12.15", "pytest=9.2.0"]
        args: list[str] = []
        root = make_repo(
            {
                config: '[tool.pytest.ini_options]\ntestpaths=["tests"]\n',
                lock: "version = 1\n",
                files[0]: "def test_a():\n    assert True\n",
                files[1]: "def test_b():\n    assert True\n",
            }
        )
        reports = [
            '<testsuite><testcase classname="tests.test_a" name="first" time="1.2"/></testsuite>',
            '<testsuite><testcase classname="tests.test_a" name="second" time="1.3"/>'
            '<testcase classname="tests.test_b" name="ok" time="2"/></testsuite>',
        ]
    else:
        package, config, lock = "pkg", "vitest.config.ts", "pkg/pnpm-lock.yaml"
        files = ["pkg/a.test.ts", "pkg/b.test.ts"]
        runtime = ["node=24.0.0", "vitest=4.1.12", "vite=8.0.0"]
        args = ["--runner-arg=run"]
        root = make_repo(
            {
                "pkg/package.json": '{"devDependencies":{"vitest":"4.1.12"}}',
                "pkg/vitest.config.ts": "export default {test:{globals:true}}",
                lock: "lockfileVersion: '9.0'\n",
                **dict.fromkeys(files, "test('passed', () => {});\n"),
            }
        )
        reports = [
            '<testsuites><testsuite><testcase file="a.test.ts" name="ok" time="2.5"/></testsuite>'
            '<testsuite><testcase file="b.test.ts" name="ok" time="2"/></testsuite></testsuites>',
        ]
    (root / "meizel.policy.toml").write_text(
        '[test-cache]\nenv = ["CACHE_SETTING", "ABSENT_CACHE_SETTING"]\n', encoding="utf-8"
    )
    git(root, "add", "meizel.policy.toml")
    commit(root)
    scope = ["--runner", runner, "--package", package, "--config", config]
    execution, inventory, run_files, plan_path, receipt, summary = (
        tmp_path / name
        for name in ("execution", "inventory", "run-files", "plan", "receipt", "summary")
    )
    inventory.write_text(
        json.dumps(
            {
                "schema": "v2",
                "runner": runner,
                "package": package,
                "config": (Path(package) / config).as_posix(),
                "profile": "ci",
                "files": files,
            }
        ),
        encoding="utf-8",
    )
    env = _fixture_environment() | {"CACHE_SETTING": "present"}
    env.pop("ABSENT_CACHE_SETTING", None)

    def call(*args: str | Path, status: int = 0) -> subprocess.CompletedProcess[bytes]:
        results: list[subprocess.CompletedProcess[bytes]] = []
        artifacts: list[tuple[bytes, ...]] = []
        named_outputs = ("--out", "--evidence-out", "--run-files-out", "--markdown-summary")
        outputs = [Path(args[index + 1]) for index, arg in enumerate(args) if arg in named_outputs]
        for cmd in _commands():
            results.append(
                subprocess.run(  # noqa: S603 - the fixture supplies all commands
                    [*cmd, "--repo", str(root), "--jobs", "1", "test-cache", *args],
                    env=env,
                    capture_output=True,
                    check=False,
                )
            )
            written = [path for path in outputs if path.is_file()]
            artifacts.append(tuple(path.read_bytes() for path in written))
            if sys.platform != "win32":
                assert all(stat.S_IMODE(path.stat().st_mode) & 0o077 == 0 for path in written)
        assert all(result == artifacts[0] for result in artifacts)
        first = results[0]
        for result in results:
            assert result.returncode == status, (args, result.stdout, result.stderr)
            assert result.stdout == first.stdout
            assert result.stderr == first.stderr
        return first

    call(
        "execution",
        *scope,
        "--profile",
        "ci",
        "--lockfile",
        lock,
        *[f"--runtime={version}" for version in runtime],
        "--isolated",
        "--deterministic",
        "--out",
        execution,
    )
    generated = json.loads(execution.read_bytes())
    assert generated["environment"] == {"CACHE_SETTING": "present", "ABSENT_CACHE_SETTING": None}
    lock_digest = hashlib.sha256((root / lock).read_bytes()).hexdigest()
    encoded_locks = json.dumps({lock: lock_digest}, separators=(",", ":")).encode()
    assert generated["dependency_identity"] == hashlib.sha256(encoded_locks).hexdigest()
    bound = [*scope, *args, "--lane", "all", "--execution", str(execution)]
    plan_args = [*bound, "--inventory", str(inventory), "--run-files-out", str(run_files)]
    initial = call("plan", *plan_args)
    plan_path.write_bytes(initial.stdout)
    plan = json.loads(initial.stdout)
    assert plan["decision"] == "SELECTED", plan
    assert plan["run"] == files
    assert run_files.read_text(encoding="utf-8").splitlines() == files
    boundary = json.loads(call("snapshot", *bound).stdout)
    assert boundary == {
        "schema": "v2",
        "snapshot": plan["snapshot"],
        "invocation": plan["invocation"],
        "dirty": False,
    }

    pair_args: list[str | Path] = []
    report_args: list[str | Path] = []
    for index, text in enumerate(reports):
        junit, evidence = tmp_path / f"junit-{index}", tmp_path / f"evidence-{index}"
        child = (
            "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2]); "
            "print(sys.argv[3]); print('diagnostic', file=sys.stderr)"
        )
        observed = call(
            "observe",
            *bound,
            "--cwd",
            package,
            "--junit",
            junit,
            "--evidence-out",
            evidence,
            "--",
            sys.executable,
            "-c",
            child,
            junit,
            text,
            "literal; --flag",
        )
        assert observed.stdout == b"literal; --flag\n"
        assert observed.stderr == b"diagnostic\n"
        report_args.extend(["--junit", junit])
        pair_args.extend(["--evidence", evidence, "--junit", junit])

    attest_args = [
        "attest",
        "--plan",
        plan_path,
        *pair_args,
        "--nonce",
        "fixture",
        "--out",
        receipt,
    ]
    call(*attest_args, "--mode", "active")
    assert json.loads(receipt.read_bytes())["mode"] == "active"
    call(*attest_args)
    assert json.loads(receipt.read_bytes())["attempted"] == files
    common = ["--plan", plan_path, *report_args, "--receipt", receipt]
    recorded = call("record", *common)
    # Repeated recording by the other engine is idempotent.
    assert json.loads(recorded.stdout)["recorded"] == 2
    warm = call("plan", *plan_args)
    plan_path.write_bytes(warm.stdout)
    assert run_files.read_bytes() == b""
    call(*attest_args)
    outcome = json.loads(call("report", "--strict", *common, "--markdown-summary", summary).stdout)
    assert outcome["saved_seconds"] == 4.5
    assert "| Would skip | 2 (100.0%) |" in summary.read_text(encoding="utf-8")

    evidence = tmp_path / "evidence-0"
    sidecar = json.loads(evidence.read_bytes())
    sidecar["after"]["dirty"] = True
    evidence.write_text(json.dumps(sidecar), encoding="utf-8")
    assert json.loads(call(*attest_args, status=1).stderr)["diagnostic"] == "dirty-worktree"
    sidecar["after"]["dirty"] = False
    evidence.write_text(json.dumps(sidecar), encoding="utf-8")

    first_report = tmp_path / "junit-0"
    first_report.write_text(reports[0] + " ", encoding="utf-8")
    bad_receipt = tmp_path / "rejected"
    bad = call(*attest_args[:-1], bad_receipt, status=1)
    assert json.loads(bad.stderr)["diagnostic"] == "report-digest-mismatch"
    assert not bad_receipt.exists()

    # Keep report integrity valid so strict verification reaches the failed testcase.
    first_case = "<testcase " + reports[0].split("<testcase ", 1)[1].split("/>", 1)[0]
    first_report.write_text(
        reports[0].replace(first_case + "/>", first_case + "><failure/></testcase>"),
        encoding="utf-8",
    )
    sidecar["report_digest"] = hashlib.sha256(first_report.read_bytes()).hexdigest()
    evidence.write_text(json.dumps(sidecar), encoding="utf-8")
    call(*attest_args)
    failed = json.loads(
        call("report", "--strict", *common, "--markdown-summary", summary, status=1).stdout
    )
    assert failed["would_skip_failed"] == files[:1]
    assert "**Warning: skippable files failed.**" in summary.read_text(encoding="utf-8")

    # Changing one file leaves the other pass reusable. The selected filename is
    # a child argument, while the fingerprint still describes the full invocation.
    target = root / files[1]
    comment = "#" if runner == "pytest" else "//"
    target.write_text(
        target.read_text(encoding="utf-8") + f"\n{comment} changed\n", encoding="utf-8"
    )
    git(root, "add", files[1])
    commit(root)
    partial = call("plan", *plan_args)
    plan_path.write_bytes(partial.stdout)
    assert json.loads(partial.stdout)["skippable"] == files[:1]
    assert json.loads(partial.stdout)["run"] == files[1:]
    assert json.loads(partial.stdout)["invocation"] == plan["invocation"]
    active = [
        "attest",
        "--plan",
        plan_path,
        "--nonce",
        "active",
        "--mode",
        "active",
        "--out",
        receipt,
    ]
    assert json.loads(call(*active, status=1).stderr)["diagnostic"] == "unpaired-evidence"

    one_report, one_evidence = tmp_path / "one-junit", tmp_path / "one-evidence"
    child = (
        "import pathlib,sys; label=sys.argv[2]; "
        "attributes=('classname=\"'+label[:-3].replace('/', '.')+'\"') if label.endswith('.py') "
        "else ('file=\"'+label+'\"'); "
        "pathlib.Path(sys.argv[1]).write_text('<testsuite><testcase '+attributes+"
        '\' name="partial" time="1"/></testsuite>\')'
    )
    call(
        "observe",
        *bound,
        "--cwd",
        package,
        "--junit",
        one_report,
        "--evidence-out",
        one_evidence,
        "--",
        sys.executable,
        "-c",
        child,
        one_report,
        Path(files[1]).relative_to(package),
    )
    observation = json.loads(one_evidence.read_bytes())
    assert (
        observation["before"]["invocation"]
        == observation["after"]["invocation"]
        == plan["invocation"]
    )
    call(*active, "--evidence", one_evidence, "--junit", one_report)
    assert json.loads(receipt.read_bytes())["attempted"] == files[1:]
    active_report = ["--plan", plan_path, "--receipt", receipt]
    passed = call(
        "report", "--strict", *active_report, "--junit", one_report, "--markdown-summary", summary
    )
    assert json.loads(passed.stdout)["would_skip_not_run"] == files[:1]
    assert "Mode: active" in summary.read_text(encoding="utf-8")
    assert "| Skipped by cache | 1 (50.0%) |" in summary.read_text(encoding="utf-8")
    result = call("record", *active_report, "--junit", one_report)
    assert json.loads(result.stdout)["tests"] == files[1:]

    warm = call("plan", *plan_args)
    plan_path.write_bytes(warm.stdout)
    assert json.loads(warm.stdout)["skippable"] == files
    assert run_files.read_bytes() == b""
    live = ["--execution", execution, "--config", config, *args]
    assert json.loads(call(*active, status=1).stderr)["diagnostic"] == "missing-execution"
    shadow = [part if part != "active" else "shadow" for part in active]
    assert json.loads(call(*shadow, *live, status=1).stderr)["diagnostic"] == "unpaired-evidence"
    assert (
        json.loads(call(*active, *live, "--env", "CHANGED=1", status=1).stderr)["diagnostic"]
        == "invocation-mismatch"
    )
    call(*active, *live)
    zero = json.loads(receipt.read_bytes())
    assert zero["mode"] == "active" and zero["exit_code"] == 0
    assert zero["attempted"] == zero["reports"] == []
    assert zero["snapshot_before"] == zero["snapshot_after"] == json.loads(warm.stdout)["snapshot"]
    zero_report = call("report", "--strict", *active_report, "--markdown-summary", summary)
    assert json.loads(zero_report.stdout)["diagnostics"] == []
    assert "| Skipped by cache | 2 (100.0%) |" in summary.read_text(encoding="utf-8")
    assert json.loads(call("record", *active_report).stdout)["recorded"] == 0

    dirt = root / "late-change.txt"
    dirt.write_text("untracked\n", encoding="utf-8")
    assert json.loads(call(*active, *live, status=1).stderr)["diagnostic"] == "dirty-worktree"
    git(root, "add", dirt.name)
    commit(root)
    assert json.loads(call(*active, *live, status=1).stderr)["diagnostic"] == "snapshot-mismatch"


def test_observe_preserves_exit_code_and_distinguishes_dirty_or_stale_reports(
    make_repo: RepoFactory, tmp_path: Path
) -> None:
    root = make_repo({PYTEST_A: "def test_a():\n    assert True\n"})
    commit(root)
    junit, evidence = tmp_path / "junit", tmp_path / "evidence"
    script = (
        "from pathlib import Path; import sys; "
        "Path(sys.argv[1]).write_text('<testsuite/>'); "
        f"Path({str(root / PYTEST_A)!r}).write_text('# touched'); "
        "sys.exit(27)"
    )
    env = _fixture_environment()
    for cmd in _commands():
        (root / PYTEST_A).write_text("def test_a():\n    assert True\n", encoding="utf-8")
        argv = [
            *cmd,
            "--repo",
            str(root),
            "test-cache",
            "observe",
            "--junit",
            str(junit),
            "--evidence-out",
            str(evidence),
            "--",
            sys.executable,
            "-c",
        ]
        result = subprocess.run(  # noqa: S603 - commands and child scripts belong to the fixture
            [*argv, script, str(junit)], env=env, capture_output=True, check=False
        )
        assert result.returncode == 27, result.stderr
        document = json.loads(evidence.read_bytes())
        assert document["exit_code"] == 27
        assert document["before"]["dirty"] is False
        assert document["after"]["dirty"] is True
        assert document["before"]["snapshot"] != document["after"]["snapshot"]
        stale = subprocess.run(  # noqa: S603 - commands and child scripts belong to the fixture
            [*argv, "raise SystemExit(13)"], env=env, capture_output=True, check=False
        )
        assert stale.returncode == 13
        assert b"missing or unchanged JUnit report" in stale.stderr
        assert not evidence.exists()
        no_boundary = subprocess.run(  # noqa: S603 - commands and child scripts belong to the fixture
            [
                *cmd,
                "--repo",
                str(tmp_path),
                "test-cache",
                "observe",
                "--junit",
                str(junit),
                "--evidence-out",
                str(evidence),
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(17)",
            ],
            env=env,
            capture_output=True,
            check=False,
        )
        assert no_boundary.returncode == 17
        assert b"cannot capture before boundary" in no_boundary.stderr


if __name__ == "__main__":
    raise SystemExit(main())
