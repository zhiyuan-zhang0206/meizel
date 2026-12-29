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
    "apps/b/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
    "apps/b/tsconfig.json": "{}",
    "apps/b/value.test.ts": 'import {test} from "vitest"; test("other", () => {});',
    "apps/c/package.json": '{"name":"c","dependencies":{"@app/a":"link:../a","vitest":"5.0.0"}}',
    "apps/c/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
    "apps/c/tsconfig.json": "{}",
    "apps/c/consumer.test.ts": 'import {test} from "vitest"; import {value} from "@app/a"; test("consumer", () => value);',
    "apps/c/skipped.test.ts": 'import {test as spec} from "vitest"; spec.skip("skipped", () => {});',
    "python/api/pyproject.toml": '[project]\nname="api"\nversion="1.0"\n',
    "python/api/uv.lock": "version = 1\n",
    "python/api/tests/test_contract.py": "def test_value():\n    assert True\n",
    "python/cli/pytest.ini": "[pytest]\n",
    "python/cli/pyproject.toml": '[project]\nname="cli"\nversion="1.0"\n',
    "python/cli/uv.lock": "version = 1\n",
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
        "python/cli/uv.lock",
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


@pytest.mark.parametrize("version", ("4.1.12", "5.0.0"))
def test_vitest_plan_records_only_proven_complete_passes(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path, version: str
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
    evidence = plan_evidence(tmp_path, "vitest", "apps/b", None, [test], ["apps/b/pnpm-lock.yaml"])
    execution = Path(evidence[-1])
    fields = json.loads(execution.read_text(encoding="utf-8"))
    fields["runtime"]["vitest"] = version
    execution.write_text(json.dumps(fields), encoding="utf-8")
    initial = output(root, capsys, *plan_args, *evidence)
    assert initial == output(
        root,
        capsys,
        *plan_args,
        "--runner-arg=--reporter",
        "--runner-arg=json",
        "--runner-arg=--reporter=junit",
        "--runner-arg=--outputFile",
        "--runner-arg=out.json",
        "--runner-arg=--outputFile.json=out.json",
        "--runner-arg=--outputFile.junit=out.xml",
        *evidence,
    )
    for unsupported in ("--shard=1/2", "--reporter=./custom-reporter.mjs"):
        assert (
            output(root, capsys, *plan_args, f"--runner-arg={unsupported}", *evidence)["keys"] == {}
        )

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

    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<testsuites tests="2"><testsuite tests="2">'
        '<testcase file="value.test.ts" name="same" time="0.001"/>'
        '<testcase file="value.test.ts" name="same" time="0.002"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    write_receipt(receipt, initial, [junit])
    assert output(
        root,
        capsys,
        "test-cache",
        "record",
        "--plan",
        str(plan_file),
        "--junit",
        str(junit),
        "--receipt",
        str(receipt),
    )["tests"] == [test]

    write(root, {"apps/a/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n# changed'})
    unchanged = output(root, capsys, *plan_args, *evidence)
    assert unchanged["keys"] == initial["keys"]
    assert unchanged["skippable"] == [test]
    assert unchanged["snapshot"] != initial["snapshot"]
    write(root, {"apps/b/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n# updated'})
    assert output(root, capsys, *plan_args, *evidence)["skippable"] == []


def test_byte_inputs_do_not_execute_sources(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    data_test = "tests/test_data.py"
    import_test = "tests/test_import.py"
    launch_test = "tests/test_launch.py"
    root = make_repo(
        {
            "pyproject.toml": "",
            "uv.lock": "version = 1\n",
            "conftest.py": "from tests.fixtures import leak_guard\n",
            "tests/__init__.py": "",
            "tests/fixtures/__init__.py": "",
            "tests/fixtures/leak_guard.py": "from pathlib import Path\nPath('guard.log').read_text()\n",
            "assets/__init__.py": "",
            "assets/probe.py": "from pathlib import Path\nPath('payload.txt').read_text()\n",
            data_test: (
                "from pathlib import Path\n"
                "def test_data():\n"
                "    assert list((Path(__file__).parents[1] / 'assets').glob('*.py'))\n"
            ),
            import_test: "from assets import probe\n\ndef test_import():\n    assert probe\n",
            launch_test: (
                "import subprocess, sys\n"
                "from pathlib import Path\n"
                "def test_launch(tmp_path):\n"
                "    source = Path(__file__).parents[1] / 'assets' / 'probe.py'\n"
                "    script = tmp_path / 'probe.py'\n"
                "    script.write_bytes(source.read_bytes())\n"
                "    subprocess.run([sys.executable, script], check=True)\n"
            ),
        }
    )
    evidence = plan_evidence(
        tmp_path,
        "pytest",
        ".",
        "pyproject.toml",
        [data_test, import_test, launch_test],
        ["uv.lock"],
    )
    plan = output(root, capsys, "test-cache", "plan", *evidence)
    assert plan["decision"] == "SELECTED"
    assert set(plan["keys"]) == {data_test}
    assert plan["unbounded"] == {
        import_test: "unanchored-read:assets/probe.py",
        launch_test: "unanchored-read:assets/probe.py",
    }
    write(root, {"assets/probe.py": "from pathlib import Path\nPath('other.txt').read_text()\n"})
    changed = output(root, capsys, "test-cache", "plan", *evidence)
    assert changed["keys"][data_test] != plan["keys"][data_test]


@pytest.mark.parametrize(
    ("producer_path", "producer"),
    [
        ("producer.py", "import vendor\nfrom pathlib import Path\nPath('data.txt').read_text()\n"),
        (
            "producer.mjs",
            "import { readFileSync } from 'node:fs';\nconsole.log(readFileSync('data.txt', 'utf8'));\n",
        ),
    ],
)
def test_contract_hashes_declared_bytes_without_executing_them(
    make_repo: RepoFactory,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    producer_path: str,
    producer: str,
) -> None:
    test = "tests/test_contract.py"
    root = make_repo(
        {
            "meizel.policy.toml": (
                '[test-graph]\nfrontend-prefixes = ["front/"]\n'
                "[[test-graph.contract-edges]]\n"
                f'consumers = ["{test}"]\ninputs = ["{producer_path}", "front/payload.txt"]\n'
                '[test-cache.external-effects]\nvendor = "unsafe"\n'
            ),
            producer_path: producer,
            test: (
                "from pathlib import Path\n"
                "def test_contract():\n"
                "    assert (Path(__file__).parents[1] / 'front/payload.txt').read_bytes()\n"
            ),
            "front/payload.txt": "good\n",
            "pyproject.toml": "[tool.pytest.ini_options]\n",
            "uv.lock": "version = 1\n",
        }
    )
    evidence = plan_evidence(tmp_path, "pytest", ".", "pyproject.toml", [test], ["uv.lock"])
    plan = output(root, capsys, "test-cache", "plan", *evidence)
    assert plan["decision"] == "SELECTED"
    assert plan["unbounded"] == {}
    assert set(plan["keys"]) == {test}
    write(root, {"front/payload.txt": "bad\n"})
    changed = output(root, capsys, "test-cache", "plan", *evidence)
    assert changed["keys"][test] != plan["keys"][test]
    selection = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "front/payload.txt"
    )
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
    static_test = "apps/b/closed.test.ts"
    dynamic_test = "apps/b/random.test.ts"
    mutable_test = "apps/b/mutable.test.ts"
    shared_suite_test = "apps/b/shared-suite.test.ts"
    root = make_repo(
        FILES
        | {
            static_test: """
                import { describe, test } from "vitest";
                const rows = ["one", "two"] as const;
                describe.each(rows)("row %s", () => {
                    test("fixed case", () => {});
                });
                for (const name of rows) {
                    test(`loop case ${name}`, () => {});
                }
                function register(name: string) {
                    test(`helper case ${name}`, () => {});
                }
                register("one");
            """,
            dynamic_test: """
                import { test } from "vitest";
                export function register() { test("external helper", () => {}); }
                if (Math.random() < 0.5) test("random case", () => {});
            """,
            mutable_test: """
                import { test } from "vitest";
                const row = { name: "known" };
                const cases = [row];
                row.name = String(Math.random());
                test.each(cases)("$name", () => {});
            """,
            shared_suite_test: """
                import { describe, test } from "vitest";
                const cases = [{ name: "known" }];
                describe.each(cases)("case", row => {
                    row.name = String(Math.random());
                    test("inside", () => {});
                });
                test.each(cases)("$name", () => {});
            """,
        }
    )
    commit(root)
    evidence = plan_evidence(
        tmp_path,
        "vitest",
        "apps/b",
        None,
        ["apps/b/value.test.ts", static_test, dynamic_test, mutable_test, shared_suite_test],
        ["apps/b/pnpm-lock.yaml"],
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
        if args == ("tests", "--lang", "typescript", "--json", "--lane", "native"):
            reasons = json.loads(python.out)["reasons"]
            assert static_test not in reasons
            assert reasons[dynamic_test] == "dynamic-test-registration"
            assert reasons[mutable_test] == "dynamic-test-registration"
            assert reasons[shared_suite_test] == "dynamic-test-registration"
        if "--inventory" in args:
            assert set(json.loads(python.out)["keys"]) == {"apps/b/value.test.ts", static_test}


def test_cross_language_plan_only_reads_related_scope_diagnostics(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    consumer = "services/client/tests/test_api.py"
    policy = f'[[test-graph.contract-edges]]\nconsumers = ["{consumer}"]\ninputs = ["{{source}}"]\n'
    root = make_repo(
        {
            "services/client/pyproject.toml": "",
            "services/client/uv.lock": "version = 1\n",
            consumer: "def test_api():\n    assert True\n",
            "db/schema.sql": "SELECT 1;",
            "apps/good/package.json": '{"name":"good","devDependencies":{"vitest":"5.0.0"}}',
            "apps/good/index.ts": "export const value = 1;",
            "apps/good/value.test.ts": 'import {test} from "vitest"; import "./index"; test("value", () => {});',
            "apps/bad/package.json": '{"name":"bad","devDependencies":{"vitest":"5.0.0"}}',
            "apps/bad/index.ts": 'import "./missing";',
            "apps/bad/value.test.ts": 'import {test} from "vitest"; import "./index"; test("value", () => {});',
            "meizel.policy.toml": policy.format(source="db/schema.sql"),
        }
    )
    unrelated = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "apps/good/index.ts"
    )
    assert unrelated["decision"] == "SELECTED"
    assert unrelated["tests"] == ["apps/good/value.test.ts"]
    assert unrelated["diagnostics"] == []
    related = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "apps/bad/index.ts"
    )
    assert related["decision"] == "FULL"
    assert related["full_scopes"] == ["apps/bad"]
    assert related["tests"] == ["apps/bad/value.test.ts"]

    evidence = plan_evidence(
        tmp_path,
        "pytest",
        "services/client",
        "services/client/pyproject.toml",
        [consumer],
        ["services/client/uv.lock"],
    )
    plan = output(root, capsys, "test-cache", "plan", "--package", "services/client", *evidence)
    assert plan["decision"] == "SELECTED"
    assert set(plan["keys"]) == {consumer}
    write(root, {"meizel.policy.toml": policy.format(source="apps/bad/index.ts")})
    plan = output(root, capsys, "test-cache", "plan", "--package", "services/client", *evidence)
    assert plan["decision"] == "FULL"
    assert plan["reasons"] == [
        {"code": "unresolved-typescript-import", "path": "apps/bad/index.ts", "scope": "apps/bad"}
    ]


def test_imported_root_helper_does_not_carry_other_root_import_diagnostics(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    test = "apps/client/check.test.ts"
    root = make_repo(
        {
            "package.json": '{"name":"root","private":true}',
            "tools/helper.ts": "export const value = 1;",
            "tools/standalone.ts": 'import "../apps/other/entry";',
            "apps/other/package.json": '{"name":"other"}',
            "apps/other/entry.ts": "import(globalThis.entry);",
            "apps/client/package.json": '{"name":"client","devDependencies":{"vitest":"5.0.0"}}',
            "apps/client/pnpm-lock.yaml": "lockfileVersion: 9.0",
            "apps/client/input.ts": "export const input = 1;",
            test: """
import { test } from "vitest";
import "./input";
import "../../tools/helper";
test("client", () => {});
""",
        }
    )
    selected = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "apps/client/input.ts"
    )
    assert selected["decision"] == "SELECTED"
    assert selected["tests"] == [test]
    assert selected["diagnostics"] == []
    plan = output(
        root,
        capsys,
        "test-cache",
        "plan",
        "--runner",
        "vitest",
        "--package",
        "apps/client",
        "--runner-arg=run",
        *plan_evidence(
            tmp_path, "vitest", "apps/client", None, [test], ["apps/client/pnpm-lock.yaml"]
        ),
    )
    assert plan["decision"] == "SELECTED", plan["reasons"]
    assert set(plan["keys"]) == {test}
    assert plan["reasons"] == []


def test_dynamic_imports_select_consumers_without_disabling_clean_test_keys(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    own, transitive, clean = (
        "apps/client/direct.test.ts",
        "apps/client/dependent.test.ts",
        "apps/client/clean.test.ts",
    )
    package = "apps/client"
    lock = f"{package}/pnpm-lock.yaml"
    provider_lock = "packages/provider/pnpm-lock.yaml"
    root = make_repo(
        {
            f"{package}/package.json": (
                '{"name":"client","dependencies":{"@fixture/provider":"workspace:*"},'
                '"devDependencies":{"vitest":"5.0.0"}}'
            ),
            lock: "lockfileVersion: 9.0",
            f"{package}/helper.ts": "export const load = (target: string) => import(target);",
            f"{package}/standalone.ts": "import(globalThis.entry);",
            f"{package}/input.ts": "export const input = 1;",
            own: 'import {test} from "vitest"; test("direct", () => import(globalThis.entry));',
            transitive: 'import {test} from "vitest"; import "./helper"; test("dependent", () => {});',
            clean: 'import {test} from "vitest"; import "./input"; test("clean", () => {});',
            f"{package}/uses-provider.ts": 'import "@fixture/provider";',
            "packages/provider/package.json": '{"name":"@fixture/provider","exports":"./index.ts"}',
            provider_lock: "lockfileVersion: 9.0",
            "packages/provider/index.ts": "export const value = 1;",
            "packages/provider/data.json": "{}",
            "apps/other/package.json": '{"name":"other","devDependencies":{"vitest":"5.0.0"}}',
            "apps/other/input.ts": "export const unrelated = 1;",
            "apps/other/check.test.ts": 'import {test} from "vitest"; import "./input"; test("other", () => {});',
        }
    )
    provider = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "packages/provider/data.json"
    )
    assert provider["decision"] == "SELECTED"
    assert provider["tests"] == sorted([own, transitive])
    assert provider["diagnostics"] == []
    impact = output(
        root, capsys, "impacted", "--lang", "all", "--json", "packages/provider/data.json"
    )
    assert impact["decision"] == "SELECTED"
    assert impact["files"] == sorted(
        [own, transitive, f"{package}/helper.ts", f"{package}/standalone.ts"]
    )
    unrelated = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", "apps/other/input.ts"
    )
    assert unrelated["decision"] == "SELECTED"
    assert unrelated["tests"] == ["apps/other/check.test.ts"]
    plan = output(
        root,
        capsys,
        "test-cache",
        "plan",
        "--runner",
        "vitest",
        "--package",
        package,
        "--runner-arg=run",
        *plan_evidence(
            tmp_path, "vitest", package, None, [own, transitive, clean], [lock, provider_lock]
        ),
    )
    assert plan["decision"] == "SELECTED", plan["reasons"]
    assert set(plan["keys"]) == {clean}
    assert plan["unbounded"] == {
        own: f"dynamic-import:{own}",
        transitive: f"dynamic-import:{package}/helper.ts",
    }

    write(root, {f"{package}/broken.ts": 'import "./missing";'})
    assert (
        output(
            root,
            capsys,
            "tests",
            "--lang",
            "all",
            "--json",
            "--changed",
            "packages/provider/data.json",
        )
        == provider
    )
    selected = output(
        root, capsys, "tests", "--lang", "all", "--json", "--changed", f"{package}/input.ts"
    )
    assert selected["decision"] == "FULL"
    assert selected["full_scopes"] == [package]
    assert selected["diagnostics"] == [f"{package}/broken.ts: unresolved-typescript-import"]


def test_runtime_aliases_and_public_assets_follow_their_own_runner(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    files = {
        "shared/index.ts": 'import "theme"; import "./style.css";',
        "shared/style.css": '@font-face { src: url("/fonts/theme.woff"); }',
    }
    for app in ("a", "b"):
        package = f"apps/{app}"
        files.update(
            {
                f"{package}/package.json": '{"devDependencies":{"vitest":"5.0.0"}}',
                f"{package}/pnpm-lock.yaml": "lockfileVersion: 9.0",
                f"{package}/vitest.config.ts": """
import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
export default defineConfig({
  resolve: { alias: { theme: fileURLToPath(new URL("./theme.ts", import.meta.url)) } },
  plugins: [{
    name: "dev-only", apply: "serve",
    configureServer(server) {
      server.middlewares.use("/dev", (_request, response) => {
        response.end(fs.readFileSync("dev.cfg"));
      });
    },
  }],
  server: { port: process.env.PORT },
  test: { restoreMocks: true },
});
""",
                f"{package}/theme.ts": "export const theme = 'dark';",
                f"{package}/public/fonts/theme.woff": "font",
                f"{package}/theme.test.ts": """
import { test } from "vitest";
import "../../shared";
test("theme", () => {});
""",
            }
        )
    root = make_repo(files)
    for changed in ("apps/a/theme.ts", "apps/a/public/fonts/theme.woff", "apps/a/vitest.config.ts"):
        changed_tests = output(
            root, capsys, "tests", "--lang", "typescript", "--json", "--changed", changed
        )
        assert changed_tests["decision"] == "SELECTED", changed_tests["diagnostics"]
        assert changed_tests["tests"] == ["apps/a/theme.test.ts"]

    def plan(app: str) -> dict:
        package = f"apps/{app}"
        evidence = plan_evidence(
            tmp_path,
            "vitest",
            package,
            f"{package}/vitest.config.ts",
            [f"{package}/theme.test.ts"],
            [f"{package}/pnpm-lock.yaml"],
        )
        result = output(
            root,
            capsys,
            "test-cache",
            "plan",
            "--runner",
            "vitest",
            "--package",
            package,
            "--runner-arg=run",
            *evidence,
        )
        assert result["decision"] == "SELECTED", result["reasons"]
        assert set(result["keys"]) == {f"{package}/theme.test.ts"}
        return result["keys"]

    old_a, old_b = plan("a"), plan("b")
    write(root, {"apps/a/theme.ts": "export const theme = 'light';"})
    assert plan("a") != old_a
    assert plan("b") == old_b
    old_a = plan("a")
    write(root, {"apps/a/public/fonts/theme.woff": "different font"})
    assert plan("a") != old_a
    assert plan("b") == old_b


def test_guarded_network_globals_preserve_other_native_boundaries(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    importer = 'import { test } from "vitest";\n'
    guarded = "app/guarded.test.ts"
    browser = "app/browser.test.ts"
    node = "app/node.test.ts"
    native_path = "app/boundary/local.test.ts"
    similar_path = "app/boundary-other/local.test.ts"
    python = "tests/boundary/test_local.py"
    tests = [guarded, browser, node, native_path, similar_path]
    setup = 'globalThis.fetch = () => { throw new Error("network disabled"); };'
    policy = '[test-graph]\nnative-paths = ["app/boundary/", "tests/boundary"]\n'
    root = make_repo(
        {
            "meizel.policy.toml": policy,
            "app/package.json": '{"devDependencies":{"vitest":"5.0.0"}}',
            "app/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
            "app/vitest.config.ts": 'export default {test: {setupFiles: ["./setup.ts"]}};',
            "app/setup.ts": setup,
            "app/transport.ts": (
                "export function request() { return globalThis.fetch('/api'); }\n"
                "export function stream() { return new EventSource('/events'); }\n"
            ),
            guarded: importer + 'import { request } from "./transport"; test("read", request);',
            browser: importer + 'test("socket", () => new WebSocket("ws://localhost"));',
            node: importer + 'import "node:http"; test("socket", () => fetch("/api"));',
            native_path: importer + 'test.skip("boundary", () => {});',
            similar_path: importer + 'test("isolated", () => {});',
            python: "def test_local():\n    assert True\n",
        }
    )
    evidence = plan_evidence(
        tmp_path, "vitest", "app", "app/vitest.config.ts", tests, ["app/pnpm-lock.yaml"]
    )
    plan_args = (
        "test-cache",
        "plan",
        "--runner",
        "vitest",
        "--package",
        "app",
        "--lane",
        "all",
        "--runner-arg=run",
    )
    without = output(root, capsys, *plan_args, *evidence)
    assert set(without["keys"]) == {similar_path}, without
    assert without["uncacheable"][guarded] == "native-lane:network-input"

    write(root, {"meizel.policy.toml": policy + 'guarded-globals = ["fetch"]\n'})
    partial = output(root, capsys, *plan_args, *evidence)
    assert partial["uncacheable"][guarded] == "native-lane:network-input"

    write(
        root,
        {
            "meizel.policy.toml": policy
            + 'guarded-globals = ["fetch", "EventSource", "XMLHttpRequest"]\n'
        },
    )
    planned = output(root, capsys, *plan_args, *evidence)
    assert set(planned["keys"]) == {guarded, similar_path}
    assert planned["keys"][similar_path] != without["keys"][similar_path]
    assert planned["uncacheable"] == {
        browser: "native-lane:network-input",
        native_path: "native-lane:native-path",
        node: "native-lane:network-input",
    }
    native = output(root, capsys, "tests", "--lang", "all", "--lane", "native", "--json")
    assert native["reasons"] == {
        browser: "network-input",
        native_path: "native-path",
        node: "network-input",
        python: "native-path",
    }
    assert output(root, capsys, "tests", "--lane", "native", "--json")["reasons"] == {
        python: "native-path"
    }

    write(root, {"app/setup.ts": setup.replace("network disabled", "isolated runtime")})
    rebuilt = output(root, capsys, *plan_args, *evidence)
    assert rebuilt["keys"][guarded] != planned["keys"][guarded]
