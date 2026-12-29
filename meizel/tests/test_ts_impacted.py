"""Exercise the query contract against the same checkout in both engine jobs."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from meizel.tests.synthetic import RepoFactory, commit, git, run, write

POLICY = """
[typescript]
scopes = ["apps/b"]

[[test-graph.contract-edges]]
consumers = ["services/client/tests/", "e2e/specs/"]
inputs = ["apps/a/src/", "db/migrations/", "deploy/Dockerfile"]
"""

FIXTURE = {
    "meizel.policy.toml": POLICY,
    "package.json": '{"private": true,"devDependencies":{"@playwright/test":"1.50.1"}}',
    "pnpm-workspace.yaml": 'packages:\n  - "packages/*"\n',
    "pnpm-lock.yaml": 'lockfileVersion: "9.0"\nimporters:\n  packages/one: {}\n  packages/two: {}\n',
    "packages/one/package.json": '{"name":"one"}',
    "packages/one/tsconfig.json": "{}",
    "packages/one/index.ts": "export const one = 1;",
    "packages/two/package.json": '{"name":"two"}',
    "packages/two/tsconfig.json": "{}",
    "packages/two/index.ts": "export const two = 2;",
    "apps/a/package.json": '{"name":"@demo/a","exports":"./src/index.ts"}',
    "apps/a/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
    "apps/a/tsconfig.json": '{"extends":"../../configs/tsconfig.shared.json"}',
    "apps/a/src/index.ts": 'export * from "./api";',
    "apps/a/src/api.ts": 'import "./icon.svg?url"; export const api = 1;',
    "apps/a/src/icon.svg": "<svg/>",
    "apps/b/package.json": '{"name":"b"}',
    "apps/b/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
    "apps/b/tsconfig.json": "{}",
    "apps/b/index.ts": "export const b = 1;",
    "apps/c/package.json": '{"name":"c","dependencies":{"@demo/a":"link:../a","vitest":"^4"}}',
    "apps/c/tsconfig.json": '{"files":[],"references":[{"path":"./tsconfig.app.json"}]}',
    "apps/c/tsconfig.app.json": '{"include":["src"],"references":[{"path":"../a"}]}',
    "apps/c/src/index.ts": 'import {api} from "@demo/a"; export {api};',
    "apps/c/src/mock.test.ts": 'import { vi as mocker } from "vitest"; mocker.importActual("@demo/a");',
    "configs/tsconfig.shared.json": '{\n// Shared options\n"compilerOptions": {"strict":true},\n}',
    "e2e/specs/api.spec.ts": 'import {test} from "@playwright/test"; test("api", () => {});',
    "playwright.config.ts": 'import {defineConfig} from "@playwright/test"; export default defineConfig({});',
    "db/migrations/001.sql": "SELECT 1;",
    "deploy/Dockerfile": "FROM scratch",
    "services/client/pyproject.toml": '[project]\nname="client"\nversion="1"\n',
    "services/client/uv.lock": "version = 1",
    "services/client/tests/test_api.py": "def test_api():\n    assert True\n",
    "services/other/pytest.ini": "[pytest]\n",
    "services/other/pyproject.toml": '[project]\nname="other"\nversion="1"\n',
    "services/other/uv.lock": "version = 1\n",
    "services/other/test_other.py": "def test_other():\n    assert True\n",
    ".github/workflows/ci.yml": "name: CI",
}


def query(root: Path, capture: pytest.CaptureFixture[str], *args: str) -> dict:
    assert run(root, "impacted", "--json", *args) == 0
    return json.loads(capture.readouterr().out)


def test_lock_domains_and_project_references(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(FIXTURE)
    selected = query(root, capsys, "--lang", "typescript", "apps/a/pnpm-lock.yaml")
    assert selected == {
        "decision": "SELECTED",
        "reason": "affected",
        "files": [
            "apps/a/src/api.ts",
            "apps/a/src/index.ts",
            "apps/c/src/index.ts",
            "apps/c/src/mock.test.ts",
            "e2e/specs/api.spec.ts",
        ],
        "projects": ["apps/a/tsconfig.json", "apps/c/tsconfig.app.json", "apps/c/tsconfig.json"],
        "diagnostics": [],
        "full_scopes": [],
    }
    assert query(root, capsys, "--lang", "typescript", "apps/b/pnpm-lock.yaml")["files"] == [
        "apps/b/index.ts"
    ]
    assert query(root, capsys, "--lang", "typescript", "pnpm-lock.yaml")["files"] == [
        "e2e/specs/api.spec.ts",
        "packages/one/index.ts",
        "packages/two/index.ts",
        "playwright.config.ts",
    ]
    assert query(root, capsys, "--lang", "all", "services/other/uv.lock")["files"] == [
        "services/other/test_other.py"
    ]
    assert (
        "apps/b/index.ts"
        in query(root, capsys, "--lang", "all", ".github/workflows/ci.yml")["files"]
    )


@pytest.mark.parametrize(
    "changed", ["package-lock.json", "tools/requirements.txt", "tools/pytest.ini"]
)
def test_only_supported_files_define_dependency_domains(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], changed: str
) -> None:
    root = make_repo(
        {
            "package.json": '{"private":true,"workspaces":42}',
            "pnpm-workspace.yaml": "packages: ['apps/*']\n",
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  apps/a: {}\n",
            "package-lock.json": "invalid json",
            "apps/a/package.json": '{"name":"a"}',
            "apps/a/index.ts": "export const a = 1;",
            "tools/requirements.txt": "-r missing.txt\n",
            "tools/pytest.ini": "[pytest]\n",
            "tools/tool.py": "VALUE = 1\n",
        }
    )
    result = query(root, capsys, "--lang", "all", changed)
    assert result["decision"] == "SELECTED"
    assert result["files"] == []
    assert result["diagnostics"] == []


@pytest.mark.parametrize(
    "change", ["db/migrations/001.sql", "deploy/Dockerfile", "apps/a/src/icon.svg"]
)
def test_contract_inputs_cross_languages(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], change: str
) -> None:
    root = make_repo(FIXTURE)
    result = query(root, capsys, "--lang", "all", change)
    assert "e2e/specs/api.spec.ts" in result["files"]
    assert "services/client/tests/test_api.py" in result["files"]
    assert "services/other/test_other.py" not in result["files"]
    assert run(root, "impacted", change) == 0
    assert capsys.readouterr().out == "services/client/tests/test_api.py\n"


def test_base_retains_removed_export(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(FIXTURE)
    commit(root)
    git(root, "mv", "apps/a/src/api.ts", "apps/a/src/replacement.ts")
    write(root, {"apps/a/src/index.ts": 'export * from "./replacement";'})
    result = query(root, capsys, "--lang", "typescript", "--base-ref", "HEAD", "apps/a/src/api.ts")
    assert result["decision"] == "SELECTED"
    assert result["files"] == [
        "apps/a/src/index.ts",
        "apps/c/src/index.ts",
        "apps/c/src/mock.test.ts",
        "e2e/specs/api.spec.ts",
    ]


def test_incomplete_input_is_isolated_to_the_related_packages(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(FIXTURE)
    write(
        root,
        {
            "apps/b/index.ts": 'import "./missing";',
            "apps/b/package.json": '{"name":"b","exports":"./index.ts"}',
            "apps/down/package.json": '{"name":"down","dependencies":{"b":"link:../b"}}',
            "apps/down/index.ts": 'import "b";',
        },
    )
    result = query(root, capsys, "--lang", "typescript", "apps/a/src/api.ts")
    assert result["decision"] == "SELECTED"
    assert result["diagnostics"] == []
    result = query(root, capsys, "--lang", "typescript", "apps/b/index.ts")
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["apps/b"]
    assert result["files"] == ["apps/b/index.ts", "apps/down/index.ts"]
    assert result["diagnostics"] == [
        {"code": "unresolved-typescript-import", "path": "apps/b/index.ts"}
    ]
    result = query(root, capsys, "--lang", "typescript", "apps/down/index.ts")
    assert result["full_scopes"] == ["apps/b"]
    assert run(root, "impacted", "--lang", "typescript", "apps/b/index.ts") == 2
    assert not capsys.readouterr().out


def test_compiler_and_runtime_branches_reach_the_same_importer(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "packages/provider/package.json": """
            {"name":"provider","exports":{".":{
                "types":"./types.d.ts","import":"./esm.js","require":"./common.cjs"
            }}}
        """,
            "packages/provider/types.d.ts": "export declare const answer: number;",
            "packages/provider/esm.js": "export const answer = 42;",
            "packages/provider/common.cjs": "exports.answer = 42;",
            "apps/client/package.json": '{"name":"client","dependencies":{"provider":"workspace:*"}}',
            "apps/client/tsconfig.app.json": '{"compilerOptions":{"allowJs":true},"include":["src"]}',
            "apps/client/src/main.ts": """
            import type {answer} from 'provider';
            export const runtime = import('provider');
            export const image = new URL('./nested/icon.png', import.meta.url);
            const shadow = (require: (name: string) => string) => require('shadowed-fake-package');
        """,
            "apps/client/src/nested/icon.png": "image",
        }
    )
    for path in (
        "packages/provider/types.d.ts",
        "packages/provider/esm.js",
        "packages/provider/common.cjs",
        "apps/client/src/nested/icon.png",
    ):
        result = query(root, capsys, "--lang", "typescript", path)
        assert result["decision"] == "SELECTED"
        assert result["diagnostics"] == []
        assert result["projects"] == ["apps/client/tsconfig.app.json"]
        assert "apps/client/src/main.ts" in result["files"]


def test_tsconfig_alias_rebinding_keeps_old_reachability(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    config = "apps/c/tsconfig.app.json"
    root = make_repo(
        {
            **FIXTURE,
            config: '{"include":["src"],"compilerOptions":{"paths":{"@api":["../a/src/api.ts"]}}}',
            "apps/c/src/index.ts": 'export {api} from "@api";',
        }
    )
    commit(root)
    write(
        root,
        {
            config: '{"include":["src"],"compilerOptions":{"paths":{"@api":["../a/src/replacement.ts"]}}}',
            "apps/a/src/replacement.ts": "export const api = 2;",
        },
    )
    assert (
        "apps/c/src/index.ts"
        not in query(root, capsys, "--lang", "typescript", "apps/a/src/api.ts")["files"]
    )
    result = query(root, capsys, "--lang", "typescript", "--base-ref", "HEAD", "apps/a/src/api.ts")
    assert "apps/c/src/index.ts" in result["files"]


def test_untracked_addition_and_unstaged_deletion(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "package.json": '{"name":"demo"}',
            "tsconfig.json": '{"compilerOptions":{"allowJs":true}}',
            "main.js": 'export {value} from "./value";',
            "value.js": "export const value = 1;",
        }
    )
    commit(root)
    (root / "value.js").unlink()
    (root / "value.ts").write_text("export const value = 2;", encoding="utf-8")
    result = query(
        root, capsys, "--lang", "typescript", "--base-ref", "HEAD", "value.js", "value.ts"
    )
    assert result["diagnostics"] == []
    assert result["files"] == ["main.js", "value.ts"]


@pytest.mark.parametrize(
    ("consumer", "expected"),
    [
        ("../outside.ts", "invalid-policy"),
        ("missing.ts", "missing-contract-path"),
    ],
)
def test_malformed_or_missing_contract_fails_closed(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], consumer: str, expected: str
) -> None:
    root = make_repo(
        {
            "meizel.policy.toml": f"""
            [[test-graph.contract-edges]]
            consumers = ["{consumer}"]
            inputs = ["input.json"]
        """,
            "input.json": "{}",
        }
    )
    result = query(root, capsys, "--lang", "all", "input.json")
    assert result["decision"] == "FULL"
    assert [item["code"] for item in result["diagnostics"]] == [expected]
    assert result["full_scopes"] == ["."]


def test_invalid_project_and_unavailable_base(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo({**FIXTURE, "apps/b/tsconfig.json": '{ "include": ['})
    result = query(root, capsys, "--lang", "typescript", "apps/b/index.ts")
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["apps/b"]
    assert result["diagnostics"] == [{"path": "apps/b/tsconfig.json", "code": "invalid-tsconfig"}]
    result = query(
        root, capsys, "--lang", "typescript", "--base-ref", "missing-base", "apps/b/index.ts"
    )
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["."]
    assert {"path": ".", "code": "base-unavailable"} in result["diagnostics"]


def test_polyglot_query_stdout_and_exit_status_match_engines(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    binary = os.environ.get("MEIZEL_RS_BIN")
    if not binary or os.environ.get("MEIZEL_ENGINE") != "python":
        pytest.skip("comparison requires the Python engine and MEIZEL_RS_BIN")
    root = make_repo(FIXTURE)
    commit(root)
    git(root, "mv", "apps/a/src/api.ts", "apps/a/src/replacement.ts")
    write(root, {"apps/a/src/index.ts": 'export * from "./replacement";'})
    for args in (
        ("--lang", "typescript", "--json", "apps/a/pnpm-lock.yaml"),
        ("--lang", "all", "--json", "db/migrations/001.sql"),
        ("--lang", "all", "--json", "services/other/uv.lock"),
        ("--lang", "typescript", "--base-ref", "HEAD", "--json", "apps/a/src/api.ts"),
        ("--lang", "typescript", "--base-ref", "missing-base", "--json", "apps/a/src/index.ts"),
        ("--lang", "all", "--json"),
        ("db/migrations/001.sql",),
    ):
        command = ["--repo", str(root), "--jobs", "1", "impacted", *args]
        python_status = run(root, "impacted", *args)
        python_output = capsys.readouterr()
        rust = subprocess.run(  # noqa: S603 - the test job supplies the Rust executable
            [binary, *command], capture_output=True, check=False, text=True
        )
        assert (rust.returncode, rust.stdout, rust.stderr) == (
            python_status,
            python_output.out,
            python_output.err,
        )


def test_tracked_directory_link_uses_the_admitted_target(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo({"app/tsconfig.json": "{}", "app/src/index.ts": "export const index = 1;"})
    (root / "alias").symlink_to("app/src", target_is_directory=True)
    git(root, "add", "alias")
    commit(root)
    result = query(root, capsys, "--lang", "typescript", "--base-ref", "HEAD", "app/src/index.ts")
    assert result == {
        "decision": "SELECTED",
        "reason": "affected",
        "files": ["app/src/index.ts"],
        "projects": ["app/tsconfig.json"],
        "diagnostics": [],
        "full_scopes": [],
    }
    changed_link = query(root, capsys, "--lang", "typescript", "alias")
    assert changed_link["decision"] == "FULL"
    assert changed_link["full_scopes"] == ["alias"]
    assert changed_link["diagnostics"] == [{"path": "alias", "code": "unavailable-snapshot-path"}]


@pytest.mark.parametrize("target", ["app/missing", ".."])
def test_broken_or_escaping_directory_link_fails_closed(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    root = make_repo({"app/tsconfig.json": "{}", "app/src/index.ts": "export const index = 1;"})
    (root / "alias").symlink_to(target, target_is_directory=True)
    git(root, "add", "alias")
    result = query(root, capsys, "--lang", "typescript", "app/src/index.ts")
    assert result["decision"] == "SELECTED"
    assert result["diagnostics"] == []
    result = query(root, capsys, "--lang", "typescript", "alias")
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["alias"]
    assert result["diagnostics"] == [{"path": "alias", "code": "unavailable-snapshot-path"}]


def test_inferred_external_modules_are_covered_by_the_installation_lock(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "web/package.json": '{"dependencies":{"renderer":"1.0.0"}}',
            "web/pnpm-lock.yaml": """
            lockfileVersion: '9.0'
            importers:
              .:
                dependencies:
                  renderer:
                    specifier: 1.0.0
                    version: 1.0.0
            packages:
              renderer@1.0.0: {}
              transitive@1.0.0: {}
              styling@1.0.0: {}
            snapshots:
              renderer@1.0.0:
                dependencies:
                  transitive: 1.0.0
                  styling: 1.0.0
              transitive@1.0.0: {}
              styling@1.0.0: {}
        """,
            "web/tsconfig.json": "{}",
            "web/index.ts": 'import type {Tree} from "transitive"; import "./site.css"; export type {Tree};',
            "web/site.css": '@import "styling/main.css";',
        }
    )
    assert not (root / "web/node_modules").exists()
    result = query(root, capsys, "--lang", "typescript", "web/pnpm-lock.yaml")
    assert result["decision"] == "SELECTED"
    assert result["files"] == ["web/index.ts"]
    assert result["diagnostics"] == []
    assert result["full_scopes"] == []


@pytest.mark.parametrize(
    "specifier", ["./missing", "@alias/missing", "local/missing", "web/private"]
)
def test_missing_first_party_import_expands_only_its_package(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], specifier: str
) -> None:
    root = make_repo(
        {
            "web/package.json": '{"name":"web","exports":"./index.ts"}',
            "web/pnpm-lock.yaml": 'lockfileVersion: "9.0"',
            "web/tsconfig.json": '{"compilerOptions":{"baseUrl":".","paths":{"@alias/*":["local/*"]}}}',
            "web/index.ts": f'import "{specifier}";',
            "web/local/known.ts": "export const known = 1;",
            "other/package.json": '{"name":"other"}',
            "other/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
            "other/index.ts": "export const other = 1;",
        }
    )
    result = query(root, capsys, "--lang", "typescript", "web/local/known.ts")
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["web"]
    assert result["diagnostics"] == [
        {"path": "web/index.ts", "code": "unresolved-typescript-import"}
    ]
    assert "other/index.ts" not in result["files"]


def test_missing_local_stylesheet_asset_expands_only_its_package(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "web/package.json": '{"name":"web"}',
            "web/tsconfig.json": "{}",
            "web/index.ts": 'import "./site.css";',
            "web/site.css": "header {background: url(missing.png);}",
        }
    )
    result = query(root, capsys, "--lang", "typescript", "web/index.ts")
    assert result["decision"] == "FULL"
    assert result["full_scopes"] == ["web"]
    assert result["diagnostics"] == [
        {"path": "web/site.css", "code": "unresolved-stylesheet-input"}
    ]


def test_snapshot_resolves_declared_external_paths_and_local_config_inputs(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            ".gitignore": "node_modules/\n",
            "web/package.json": '{"name":"web","dependencies":{"external-config":"1.0.0","ui-kit":"1.0.0"}}',
            "web/pnpm-lock.yaml": 'lockfileVersion: "9.0"\n',
            "web/tsconfig.json": """
                {
                  "extends": ["external-config/base.json", "./settings/shared.json"],
                  "compilerOptions": {
                    "paths": {"@external/*": ["./node_modules/ui-kit/*"]},
                  },
                }
            """,
            "web/settings/shared.json": '{"include":["../src"]}',
            "web/src/index.ts": """
                import "../node_modules/ui-kit/ui.js";
                import "@external/ui";
                export const fixtures = new URL("../fixtures/", import.meta.url);
            """,
            "web/fixtures/data.json": "{}",
        }
    )
    result = query(root, capsys, "--lang", "typescript", "web/settings/shared.json")
    write(root, {"web/node_modules/external-config/base.json": '{"extends":"./missing.json"}'})
    assert query(root, capsys, "--lang", "typescript", "web/settings/shared.json") == result
    assert result["decision"] == "SELECTED"
    assert result["files"] == ["web/src/index.ts"]
    assert result["projects"] == ["web/tsconfig.json"]
    assert result["diagnostics"] == []

    assets = query(root, capsys, "--lang", "typescript", "web/fixtures/data.json")
    assert "web/src/index.ts" not in assets["files"]


def test_source_only_workspace_entry_preserves_exports_boundaries(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "web/package.json": '{"name":"web","dependencies":{"@demo/core":"workspace:*","legacy":"workspace:*"}}',
            "pnpm-workspace.yaml": "packages: ['web', 'packages/*']\n",
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  web: {}\n  packages/core: {}\n  packages/legacy: {}\n",
            "web/core.ts": 'import "@demo/core/sub";',
            "web/legacy.ts": 'import "legacy";',
            "packages/core/package.json": """
                {
                    "name": "@demo/core",
                    "exports": {
                      "./sub": {"types": "./dist/sub.d.ts", "import": "./dist/sub.js"},
                      "./active": "./src/active.ts"
                    }
                }
            """,
            "packages/core/src/sub.ts": "export const selected = 1;",
            "packages/core/src/active.ts": "export const active = 1;",
            "packages/core/src/private.ts": "export const privateValue = 1;",
            "packages/legacy/package.json": '{"name":"legacy","main":"dist/index.js"}',
            "packages/legacy/src/index.ts": "export const selected = 1;",
        }
    )
    core = query(root, capsys, "--lang", "typescript", "packages/core/src/sub.ts")
    assert core["decision"] == "SELECTED"
    assert core["files"] == ["packages/core/src/sub.ts", "web/core.ts"]
    legacy = query(root, capsys, "--lang", "typescript", "packages/legacy/src/index.ts")
    assert legacy["decision"] == "SELECTED"
    assert legacy["files"] == ["packages/legacy/src/index.ts", "web/legacy.ts"]
    private = query(root, capsys, "--lang", "typescript", "packages/core/src/private.ts")
    assert private["files"] == ["packages/core/src/private.ts"]


def test_workspace_stylesheets_and_resource_queries(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "packages/ui/package.json": (
                '{"name":"@example/ui","exports":{"./styles/*":{"style":"./css/*"},'
                '"./icons/*":"./icons/*"}}'
            ),
            "packages/ui/css/fonts.css": "@font-face {}",
            "packages/ui/icons/icon.svg": "<svg/>",
            "web/package.json": '{"name":"web","dependencies":{"@example/ui":"link:../packages/ui"}}',
            "web/index.ts": (
                'import "./base.css";\n'
                'import "./icon.svg?inline"; import "./icon.svg?react";\n'
                'import "@example/ui/icons/icon.svg?raw";\n'
                'import "./job.ts?worker"; import "./job.ts?sharedworker";\n'
                'import "./job.ts?worker&url"; import "./job.ts?worker&inline";\n'
            ),
            "web/base.css": '@import "@example/ui/styles/fonts.css";',
            "web/icon.svg": "<svg/>",
            "web/job.ts": "export const job = 1;",
        }
    )
    for changed in (
        "packages/ui/css/fonts.css",
        "packages/ui/icons/icon.svg",
        "web/icon.svg",
        "web/job.ts",
    ):
        result = query(root, capsys, "--lang", "typescript", changed)
        assert result["decision"] == "SELECTED"
        assert "web/index.ts" in result["files"]
        assert result["diagnostics"] == []


def test_consuming_project_resolves_shared_sources_and_public_urls(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "apps/site/package.json": '{"name":"site"}',
            "apps/site/tsconfig.json": """
                {"include":["src"],"compilerOptions":{"paths":{"site/*":["./src/*"]}}}
            """,
            "apps/site/src/index.ts": 'import "../../../modules/shared/render";',
            "apps/site/src/theme.ts": "export const theme = 'dark';",
            "apps/site/src/generated.d.ts": 'import "./.build/types";',
            "apps/site/src/build.ts": 'export const build = new URL("../build/", import.meta.url);',
            "apps/site/public/fonts/font.woff": "font",
            "modules/shared/package.json": '{"name":"shared"}',
            "modules/shared/tsconfig.json": """
                {"include":["scripts"],"compilerOptions":{"paths":{"site/*":["./unknown/*"]}}}
            """,
            "modules/shared/render.ts": 'import "site/theme"; import "./style.css";',
            "modules/shared/style.css": '@font-face { src: url("/fonts/font.woff"); }',
            "modules/other/package.json": '{"name":"other"}',
            "modules/other/value.ts": "export const value = 1;",
        }
    )
    for source in ("apps/site/src/theme.ts", "apps/site/public/fonts/font.woff"):
        result = query(root, capsys, "--lang", "typescript", source)
        assert result["decision"] == "SELECTED", result["diagnostics"]
        assert {"apps/site/src/index.ts", "modules/shared/render.ts"} <= set(result["files"])
        assert result["projects"] == ["apps/site/tsconfig.json"]
    ambient = query(root, capsys, "--lang", "typescript", "apps/site/src/generated.d.ts")
    assert ambient["decision"] == "SELECTED"
    assert ambient["diagnostics"] == []

    directory = query(root, capsys, "--lang", "typescript", "apps/site/src/build.ts")
    assert directory["decision"] == "SELECTED"
    assert directory["diagnostics"] == []
