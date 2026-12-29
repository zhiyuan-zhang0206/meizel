from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from textwrap import dedent

from meizel.allowances import Policy
from meizel.checkout import GitRepo
from meizel.graph.universe import Universe
from meizel.language.typescript.dependencies import scan_dependencies
from meizel.test_graph.dependencies import SOURCE_EXTENSIONS, discover_typescript_tests


def _fixture(root: Path, files: Mapping[str, str]) -> Universe:
    for path, contents in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dedent(contents), encoding="utf-8")
    return Universe(GitRepo(root), sorted(files))


def test_config_identity_and_binding_based_classification(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "ui/package.json": '{"devDependencies":{"vitest":"5.0.0","@playwright/test":"1.60.0"}}',
            "ui/cfg/vitest.config.mts": """
            import path from "node:path";
            import { configDefaults as defaults, defineConfig as config } from "vitest/config";
            export default config({
                resolve: { alias: { "@": path.resolve(import.meta.dirname, "../src") } },
                test: { exclude: [...defaults.exclude, "src/**/flaky/**"],
                        setupFiles: ["./cfg/setup.ts"], globals: false }
            });
        """,
            "ui/cfg/vitest.flaky.config.mts": """
            import { defineConfig } from "vitest/config";
            export default defineConfig({
                test: { include: ["src/**/flaky/**/*.test.{ts,tsx}"], fileParallelism: false }
            });
        """,
            "ui/cfg/setup.ts": "",
            "ui/src/a.test.ts": """
            import { describe, test as check } from "vitest";
            describe("suite", () => check("runs", () => {}));
            function unrelated(check: { skip: () => void }) { check.skip(); }
        """,
            "ui/src/b.spec.ts": """
            import { it as check } from "vitest";
            check.skipIf(true)("conditional", () => {});
            check.only("focused", () => {});
            check.todo("later");
            check.skip("skipped", () => {});
            for (const label of ["one"]) check(label, () => {});
        """,
            "ui/src/browser.spec.ts": """
            import { test } from "@playwright/test";
            test("browser", async ({ page }) => { await page.goto("/"); });
        """,
            "ui/src/flaky/c.test.tsx": "import { test } from 'vitest'; test('race', () => {});",
        },
    )
    scan = scan_dependencies(
        universe,
        tuple(sorted(p for p in universe.files if p.endswith(SOURCE_EXTENSIONS))),
        Policy(),
        include_tests=True,
    )

    catalog = discover_typescript_tests(universe, ["ui"], scan)
    main, flaky = (
        next(p for p in catalog.profiles if p.config == f"ui/cfg/{name}.mts")
        for name in ("vitest.config", "vitest.flaky.config")
    )
    assert main.incomplete_reason is None
    assert main.files == ("ui/src/a.test.ts", "ui/src/b.spec.ts", "ui/src/browser.spec.ts")
    assert main.inputs == ("ui/cfg/setup.ts", "ui/cfg/vitest.config.mts")
    assert flaky.incomplete_reason is None
    assert flaky.files == ("ui/src/flaky/c.test.tsx",)
    assert "ui/src/a.test.ts" not in catalog.native_reasons
    assert set(catalog.native_reasons["ui/src/b.spec.ts"]) == {
        "dynamic-test-registration",
        "test-only",
        "test-skip",
        "test-todo",
    }
    assert "playwright" in catalog.native_reasons["ui/src/browser.spec.ts"]


def test_dynamic_config_preserves_candidates_with_a_full_reason(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "package.json": '{"devDependencies":{"vitest":"5.0.0"}}',
            "runner.mts": """
            import { defineConfig } from 'vitest/config';
            export default defineConfig(() => ({ test: { include: process.env.GLOBS?.split(',') } }));
        """,
            "src/a.test.ts": "import { test } from 'vitest'; test('defined', () => {});",
        },
    )
    scan = scan_dependencies(
        universe,
        ("runner.mts", "src/a.test.ts"),
        Policy(),
        include_tests=True,
    )
    catalog = discover_typescript_tests(universe, [""], scan, explicit_configs=("runner.mts",))
    profile = next(profile for profile in catalog.profiles if profile.config == "runner.mts")
    assert profile.package == ""
    assert profile.incomplete_reason == "unsupported-runner-config"
    assert profile.files == ("src/a.test.ts",)


def test_vitest_alias_mismatch_preserves_collection_and_requires_full_run(
    tmp_path: Path,
) -> None:
    universe = _fixture(
        tmp_path,
        {
            "vitest.config.mts": """
            import { defineConfig } from "vitest/config";
            import { resolve } from "node:path";
            export default defineConfig({
                resolve: { alias: { "@": resolve(import.meta.dirname, "./runtime") } },
                test: { globalSetup: resolve(import.meta.dirname, "./global-setup.ts") },
            });
        """,
            "global-setup.ts": "export default function setup() {}",
            "runtime/value.ts": "export const value = 'runtime';",
            "src/a.test.ts": "import { value } from '@/value'; console.log(value);",
        },
    )
    scan = scan_dependencies(
        universe,
        tuple(sorted(p for p in universe.files if p.endswith(SOURCE_EXTENSIONS))),
        Policy(),
        include_tests=True,
    )
    (profile,) = discover_typescript_tests(universe, [""], scan).profiles
    assert profile.incomplete_reason == "unresolved-runner-alias"
    assert profile.files == ("src/a.test.ts",)
    assert profile.inputs == ("global-setup.ts", "vitest.config.mts")
