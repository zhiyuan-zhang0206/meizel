"""Exercise the public CLI in the Python and Rust CI jobs."""

from __future__ import annotations

import shutil
import tomllib
from pathlib import Path

import pytest

from meizel.tests.synthetic import RepoFactory, git, run, write

POLICY = """
[typescript]
package-dir = ["apps/browser", "apps/desktop", "packages/api", "packages/ts-settings"]
"""

SOURCES = {
    "apps/browser/package.json": '{"name": "browser"}',
    "apps/browser/pnpm-lock.yaml": "lockfileVersion: '9.0'",
    "apps/browser/tsconfig.json": '{"files": [], "references": [{"path": "./tsconfig.client.json"}]}',
    "apps/browser/tsconfig.client.json": """
        {
          "extends": ["@demo/ts-settings/base.json", "missing-toolchain/config.json"],
          "include": ["client"]
        }
    """,
    "apps/browser/tsconfig.lint.json": "unused by module resolution",
    "apps/browser/client/main.ts": """
        import { label } from "@local/label";
        import { id } from "@demo/api";
        import { wire } from "@demo/api/wire/message";
        export const browser = label + id + wire;
    """,
    "apps/browser/client/label.ts": 'export const label = "browser";',
    "apps/desktop/package.json": '{"name": "desktop"}',
    "apps/desktop/pnpm-lock.yaml": "lockfileVersion: '9.0'",
    "apps/desktop/tsconfig.json": """
        {"compilerOptions": {"baseUrl": "./src", "paths": {"@local/*": ["*"]}}}
    """,
    "apps/desktop/src/main.ts": """
        import { label } from "@local/label.js";
        import { id } from "@demo/api";
        import { name } from "desktop-only";
        export const desktop = label + id + name;
    """,
    "apps/desktop/src/label.ts": 'export const label = "desktop";',
    "apps/desktop/src/desktop-only.ts": 'export const name = "desktop";',
    "packages/api/package.json": """
        {"name": "@demo/api", "exports": {
          ".": {"types": "./src/index.ts", "default": "./dist/index.js"},
          "./wire/*": "./src/wire/*.ts"
        }}
    """,
    "packages/api/tsconfig.json": "{}",
    "packages/api/src/index.ts": 'export const id = "api";',
    "packages/api/src/private.ts": 'export const secret = "internal";',
    "packages/api/src/wire/message.ts": 'export const wire = "message";',
    "packages/ts-settings/package.json": '{"name": "@demo/ts-settings"}',
    "packages/ts-settings/base.json": """
        {
          // Inherited paths are anchored to this file.
          "compilerOptions": {"paths": {"@local/*": ["../../apps/browser/client/*"]}}
        }
    """,
    "services/job/pyproject.toml": '[project]\nname = "job"\nversion = "1"\n',
    "services/job/uv.lock": "version = 1\n",
    "services/job/src/worker/__init__.py": "",
    "services/job/src/worker/entry.py": "from .task import run\n\nresult = run()\n",
    "services/job/src/worker/task.py": "def run():\n    return 1\n",
    "services/metrics/pyproject.toml": '[project]\nname = "metrics"\nversion = "1"\n',
    "services/metrics/uv.lock": "version = 1\n",
    "services/metrics/metrics/__init__.py": "",
    "services/metrics/metrics/entry.py": "from .count import total\n\nresult = total\n",
    "services/metrics/metrics/count.py": "total = 1\n",
}

ROLES = """
[roles]
products = ["apps"]
libraries = ["packages"]
standalone = ["services"]
"""


@pytest.mark.parametrize("adopted", [False, True])
@pytest.mark.parametrize("declared_packages", [False, True])
def test_bootstrap_a_polyglot_workspace(
    make_repo: RepoFactory, tmp_path: Path, adopted: bool, declared_packages: bool
) -> None:
    sources = dict(SOURCES)
    if declared_packages:
        sources["meizel.policy.toml"] = POLICY
    if adopted:
        sources["meizel.toml"] = ROLES
        sources["services/job/src/worker/entry.py"] = (
            "from worker.task import run\n\nresult = run()\n"
        )
        sources["services/metrics/metrics/entry.py"] = (
            "from metrics.count import total\n\nresult = total\n"
        )
    root = make_repo(sources)
    output = tmp_path / "generated"
    assert run(root, "bootstrap", "--out", str(output)) == 0
    assert not (root / "node_modules").exists()
    assert not (root / ".venv").exists()
    for directory in ("services/job", "services/metrics"):
        lock = f"{directory}/uv.lock"
        assert (root / lock).read_text(encoding="utf-8") == SOURCES[lock]
    if not adopted:
        assert not list(root.rglob("meizel.toml"))

    def manifest(directory: str) -> dict:
        return tomllib.loads((output / directory / "meizel.toml").read_text())

    assert manifest("apps/browser/client")["uses"]["main.ts"] == ["label.ts"]
    assert manifest("apps/desktop/src")["uses"]["main.ts"] == ["desktop-only.ts", "label.ts"]
    assert manifest("packages/api/src/wire")["exports"] == ["message.ts"]
    assert manifest("services/job/src/worker")["uses"]["entry.py"] == ["task.py"]
    assert manifest("services/metrics/metrics")["uses"]["entry.py"] == ["count.py"]
    if adopted:
        assert manifest(".")["roles"]["products"] == ["apps"]
    for source in output.rglob("meizel.toml"):
        shutil.copyfile(source, root / source.relative_to(output))
    git(root, "add", "-A")
    assert run(root, "check") == 0


def test_reports_missing_inherited_alias_and_unexported_workspace_import(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo({**SOURCES, "meizel.policy.toml": POLICY})
    write(
        root,
        {
            "apps/browser/client/main.ts": (
                'import "@local/missing";\n'
                'import "@demo/api/src/private";\n'
                'import "absent-external-library";\n'
            ),
        },
    )
    assert run(root, "check") == 1
    stdout = capsys.readouterr().out
    assert 'cannot resolve first-party TypeScript import "@local/missing"' in stdout
    assert 'cannot resolve first-party TypeScript import "@demo/api/src/private"' in stdout
    assert "absent-external-library" not in stdout


def test_custom_roles_govern_ambient_reads(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "meizel.toml": '[roles]\nproducts = ["clients"]\nexamples = ["sandbox"]\n',
            "clients/entry.py": "import os\n\nvalue = os.environ['NAME']\n",
            "sandbox/entry.py": "import os\n\nvalue = os.environ['NAME']\n",
        }
    )
    assert run(root, "roles", "list", "products") == 0
    assert capsys.readouterr().out == "clients\n"
    assert run(root, "check") == 1
    stdout = capsys.readouterr().out
    assert "clients/entry.py:3: [ambient-read]" in stdout
    assert "sandbox/entry.py:3: [ambient-read]" not in stdout


def test_optional_access_keeps_the_workspace_dependency(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "apps/client/package.json": '{"name": "client"}',
            "apps/client/read.ts": (
                'import * as api from "@demo/api";\n'
                "export const dotted = api.record?.items?.[0]?.value;\n"
                'export const computed = api?.["record"];\n'
            ),
            "packages/api/package.json": '{"name": "@demo/api", "types": "./index.ts"}',
            "packages/api/index.ts": "export const record = {items: [{value: 1}]};",
        }
    )
    assert run(root, "explain", "apps/client/read.ts") == 0
    stdout = capsys.readouterr().out
    assert "apps/client/read.ts:1 import" in stdout
    assert "apps/client/read.ts:2 attribute" in stdout
    assert "apps/client/read.ts:3 attribute" in stdout
