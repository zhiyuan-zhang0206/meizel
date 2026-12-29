"""End-to-end coverage of selection and v2 reuse over the same polyglot fixture."""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from meizel.tests.runner_cache_fixture import plan_evidence, write_receipt
from meizel.tests.synthetic import RepoFactory, commit, git, run, write

FILES = {
    "meizel.policy.toml": """
        [test-graph]
        frontend-prefixes = ["apps/"]
        [[test-graph.contract-edges]]
        consumers = ["python/api/tests/", "e2e/"]
        inputs = ["apps/a/src/", "db/001.sql", "deploy/Dockerfile"]
    """,
    "apps/a/package.json": '{"name":"@app/a","exports":"./src/value.ts","devDependencies":{"vitest":"5.0.0"}}',
    "apps/a/pnpm-lock.yaml": 'lockfileVersion: "9.0"',
    "apps/a/tsconfig.json": "{}",
    "apps/a/src/value.ts": "export const value = 42;",
    "apps/a/src/value.test.ts": 'import {test} from "vitest"; import {value} from "./value"; test("value", () => value);',
    "apps/b/package.json": '{"name":"b","devDependencies":{"vitest":"5.0.0"}}',
    "apps/b/package-lock.json": "{}",
    "apps/b/tsconfig.json": "{}",
    "apps/b/value.test.ts": 'import {test} from "vitest"; test("other", () => {});',
    "apps/c/package.json": '{"name":"c","dependencies":{"@app/a":"workspace:*","vitest":"5.0.0"}}',
    "apps/c/package-lock.json": "{}",
    "apps/c/tsconfig.json": "{}",
    "apps/c/consumer.test.ts": 'import {test} from "vitest"; import {value} from "@app/a"; test("consumer", () => value);',
    "apps/c/skipped.test.ts": 'import {test as spec} from "vitest"; spec.skip("skipped", () => {});',
    "python/api/pyproject.toml": '[project]\nname="api"\nversion="1.0"\n',
    "python/api/uv.lock": "version = 1\n",
    "python/api/tests/test_contract.py": "def test_value():\n    assert True\n",
    "python/cli/pytest.ini": "[pytest]\n",
    "python/cli/requirements-dev.txt": "pytest\n",
    "python/cli/test_cli.py": "def test_cli():\n    assert True\n",
    "e2e/browser.spec.ts": 'import {test} from "@playwright/test"; test("browser", () => {});',
    "e2e/playwright.config.ts": 'import {defineConfig} from "@playwright/test"; export default defineConfig({});',
    "db/001.sql": "SELECT 1;",
    "deploy/Dockerfile": "FROM scratch",
}


def output(root: Path, capsys: pytest.CaptureFixture[str], *args: str) -> dict:
    assert run(root, *args) == 0
    return json.loads(capsys.readouterr().out)


def test_selection_crosses_contracts_and_keeps_independent_lock_domains(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(FILES)
    a_lock = output(
        root,
        capsys,
        "tests",
        "--lang",
        "typescript",
        "--json",
        "--changed",
        "apps/a/pnpm-lock.yaml",
    )
    assert a_lock["decision"] == "SELECTED"
    assert "apps/a/src/value.test.ts" in a_lock["tests"]
    assert "apps/c/consumer.test.ts" in a_lock["tests"]
    assert "apps/b/value.test.ts" not in a_lock["tests"]
    runtime = output(
        root,
        capsys,
        "tests",
        "--lang",
        "all",
        "--json",
        "--changed",
        "db/001.sql",
        "deploy/Dockerfile",
    )
    assert runtime["tests"] == ["e2e/browser.spec.ts", "python/api/tests/test_contract.py"]
    python = output(root, capsys, "tests", "--json", "--changed", "apps/a/src/value.ts")
    assert "python/api/tests/test_contract.py" in python["tests"]
    other = output(
        root,
        capsys,
        "tests",
        "--lang",
        "all",
        "--json",
        "--changed",
        "python/cli/requirements-dev.txt",
    )
    assert other["tests"] == ["python/cli/test_cli.py"]
    native = output(root, capsys, "tests", "--lang", "typescript", "--json", "--lane", "native")
    assert native["tests"] == ["apps/c/skipped.test.ts", "e2e/browser.spec.ts"]


def test_comparison_uses_old_inputs_for_renamed_sources(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(FILES)
    commit(root)
    git(root, "mv", "apps/a/src/value.ts", "apps/a/src/replacement.ts")
    write(
        root,
        {
            "apps/a/package.json": '{"name":"@app/a","exports":"./src/replacement.ts","devDependencies":{"vitest":"5.0.0"}}',
            "apps/a/src/value.test.ts": 'import {test} from "vitest"; import {value} from "./replacement"; test("value", () => value);',
        },
    )
    old = output(
        root,
        capsys,
        "tests",
        "--lang",
        "all",
        "--json",
        "--base-ref",
        "HEAD",
        "--changed",
        "apps/a/src/value.ts",
    )
    assert "apps/a/src/value.test.ts" in old["tests"]
    assert "apps/c/consumer.test.ts" in old["tests"]
    assert "apps/b/value.test.ts" not in old["tests"]
    assert old["decision"] == "SELECTED"


def test_vitest_plan_records_only_proven_complete_passes(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    root = make_repo(FILES)
    test = "apps/b/value.test.ts"
    plan_args = [
        "test-cache",
        "plan",
        "--runner",
        "vitest",
        "--package",
        "apps/b",
        "--runner-arg=run",
    ]
    evidence = plan_evidence(
        tmp_path, "vitest", "apps/b", None, [test], ["apps/b/package-lock.json"]
    )
    initial = output(root, capsys, *plan_args, *evidence)
    assert initial["decision"] == "SELECTED"
    assert initial["run"] == [test]
    assert initial["skippable"] == []
    assert set(initial["keys"]) == {test}
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(initial), encoding="utf-8")
    report = tmp_path / "vitest.json"
    receipt = tmp_path / "receipt.json"

    def record(assertions: Sequence[Mapping[str, object]], exit_code: int) -> dict:
        report.write_text(
            json.dumps(
                {
                    "success": True,
                    "numTotalTestSuites": 1,
                    "testResults": [
                        {"name": test, "status": "passed", "assertionResults": assertions}
                    ],
                }
            ),
            encoding="utf-8",
        )
        write_receipt(receipt, initial, [report], exit_code=exit_code)
        return output(
            root,
            capsys,
            "test-cache",
            "record",
            "--plan",
            str(plan_file),
            "--vitest-json",
            str(report),
            "--receipt",
            str(receipt),
        )

    for assertions, exit_code in (
        ([], 0),
        ([{"status": "passed"}, {"status": "pending"}], 0),
        ([{"status": "passed"}], 1),
    ):
        assert record(assertions, exit_code)["recorded"] == 0
        assert output(root, capsys, *plan_args, *evidence)["skippable"] == []
    assert record(
        [{"status": "passed", "fullName": "other", "title": "other", "ancestorTitles": []}], 0
    )["tests"] == [test]

    write(root, {"apps/a/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n# changed'})
    unchanged = output(root, capsys, *plan_args, *evidence)
    assert unchanged["keys"] == initial["keys"]
    assert unchanged["skippable"] == [test]
    assert unchanged["snapshot"] != initial["snapshot"]
    write(root, {"apps/b/package-lock.json": '{"lockfileVersion":3}'})
    assert output(root, capsys, *plan_args, *evidence)["skippable"] == []


@pytest.mark.parametrize(
    ("producer_path", "producer", "reason"),
    [
        (
            "producer.py",
            "from pathlib import Path\nprint(Path('front/payload.txt').read_text())\n",
            "unanchored-read:producer.py",
        ),
        (
            "producer.py",
            "from pathlib import Path\nprint((Path(__file__).parent / 'front/payload.txt').read_text())\n",
            None,
        ),
        ("producer.py", "import vendor\n", "external-unsafe:producer.py:vendor"),
        (
            "producer.mjs",
            "import { readFileSync } from 'node:fs';\nconsole.log(readFileSync('front/payload.txt', 'utf8'));\n",
            "unresolved-runner-input",
        ),
    ],
)
def test_contract_consumes_producer_inputs(
    make_repo: RepoFactory,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    producer_path: str,
    producer: str,
    reason: str | None,
) -> None:
    test = "tests/test_contract.py"
    invocation = (
        f"[sys.executable, '{producer_path}']"
        if producer_path.endswith(".py")
        else f"['node', '{producer_path}']"
    )
    root = make_repo(
        {
            "meizel.policy.toml": (
                '[test-graph]\nfrontend-prefixes = ["front/"]\n'
                "[[test-graph.contract-edges]]\n"
                f'consumers = ["{test}"]\ninputs = ["{producer_path}"]\n'
                '[test-cache.external-effects]\nvendor = "unsafe"\n'
            ),
            producer_path: producer,
            test: (
                "import subprocess, sys\n"
                "def test_contract():\n"
                f"    assert subprocess.check_output({invocation}, text=True).strip() == 'good'\n"
            ),
            "front/payload.txt": "good\n",
            "pyproject.toml": "[tool.pytest.ini_options]\n",
            "uv.lock": "version = 1\n",
        }
    )
    evidence = plan_evidence(tmp_path, "pytest", ".", "pyproject.toml", [test], ["uv.lock"])
    plan = output(root, capsys, "test-cache", "plan", "--lane", "all", *evidence)
    assert plan["decision"] == "SELECTED"

    write(root, {"front/payload.txt": "bad\n"})
    changed = output(root, capsys, "test-cache", "plan", "--lane", "all", *evidence)
    selection = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "front/payload.txt"
    )
    if reason is not None:
        assert plan["keys"] == changed["keys"] == {}
        assert plan["unbounded"] == {test: reason}
        if reason.startswith("unanchored-read:"):
            assert plan["unanchored_sites"]["producer.py"][0][0] == 2
    else:
        assert changed["keys"][test] != plan["keys"][test]
    assert test in selection["tests"]


@pytest.mark.skipif(os.name != "posix", reason="requires Unix executable bits")
def test_snapshot_and_key_include_executable_permissions(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    test = "tests/test_launch.py"
    root = make_repo(
        {
            "meizel.policy.toml": (
                f'[[test-graph.contract-edges]]\nconsumers = ["{test}"]\ninputs = ["launch.sh"]\n'
            ),
            "launch.sh": "#!/bin/sh\nprintf 'good\\n'\n",
            test: (
                "import subprocess\n"
                "def test_launch():\n"
                "    assert subprocess.check_output(['./launch.sh']).strip() == b'good'\n"
            ),
            "pyproject.toml": "",
            "uv.lock": "version = 1\n",
        }
    )
    launcher = root / "launch.sh"
    launcher.chmod(0o755)
    evidence = plan_evidence(tmp_path, "pytest", ".", "pyproject.toml", [test], ["uv.lock"])
    plan = output(root, capsys, "test-cache", "plan", *evidence)
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")
    report = tmp_path / "junit.xml"
    report.write_text(
        f'<testsuite tests="1"><testcase file="{test}" name="test_launch"/></testsuite>',
        encoding="utf-8",
    )
    receipt = write_receipt(tmp_path / "receipt.json", plan, [report])
    launcher.chmod(0o644)
    changed = output(root, capsys, "test-cache", "plan", *evidence)
    assert changed["snapshot"] != plan["snapshot"]
    assert changed["keys"][test] != plan["keys"][test]
    recorded = output(
        root,
        capsys,
        "test-cache",
        "record",
        "--plan",
        str(plan_file),
        "--junit",
        str(report),
        "--receipt",
        str(receipt),
    )
    assert recorded["recorded"] == 0
    assert "snapshot-mismatch" in recorded["diagnostics"]


def test_runner_cli_bytes_match_the_native_engine(
    make_repo: RepoFactory,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    binary = os.environ.get("MEIZEL_RS_BIN")
    if not binary or os.environ.get("MEIZEL_ENGINE") != "python":
        pytest.skip("comparison requires the Python engine and MEIZEL_RS_BIN")
    root = make_repo(FILES)
    commit(root)
    evidence = plan_evidence(
        tmp_path, "vitest", "apps/b", None, ["apps/b/value.test.ts"], ["apps/b/package-lock.json"]
    )
    for args in (
        ("tests", "--lang", "all", "--json", "--changed", "db/001.sql"),
        ("tests", "--lang", "typescript", "--json", "--lane", "native"),
        (
            "tests",
            "--lang",
            "all",
            "--json",
            "--base-ref",
            "HEAD",
            "--changed",
            "apps/a/pnpm-lock.yaml",
        ),
        ("test-cache", "plan", "--runner", "vitest", "--package", "apps/b"),
        (
            "test-cache",
            "plan",
            "--runner",
            "vitest",
            "--package",
            "apps/b",
            "--runner-arg=run",
            *evidence,
        ),
    ):
        status = run(root, *args)
        python = capsys.readouterr()
        rust = subprocess.run(  # noqa: S603 - the test job supplies the binary
            [binary, "--repo", str(root), "--jobs", "1", *args],
            capture_output=True,
            check=False,
            text=True,
        )
        assert (rust.returncode, rust.stdout, rust.stderr) == (status, python.out, python.err)
