from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from textwrap import dedent

import pytest

from meizel.allowances import Policy
from meizel.checkout import GitRepo
from meizel.graph.universe import Universe
from meizel.language.typescript.dependencies import scan_dependencies
from meizel.test_graph.dependencies import (
    SOURCE_EXTENSIONS,
    RunnerProfile,
    discover_typescript_tests,
)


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


def test_vitest_alias_is_exported_for_profile_resolution(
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
    assert profile.incomplete_reason is None
    assert profile.aliases == {"@": "runtime"}
    assert profile.config_sources == ("vitest.config.mts",)
    assert profile.files == ("src/a.test.ts",)
    assert profile.inputs == ("global-setup.ts", "vitest.config.mts")


def _discover(universe: Universe, *packages: str) -> tuple[RunnerProfile, ...]:
    scan = scan_dependencies(
        universe,
        tuple(sorted(p for p in universe.files if p.endswith(SOURCE_EXTENSIONS))),
        Policy(),
        include_tests=True,
        use_cache=False,
    )
    return discover_typescript_tests(universe, packages, scan).profiles


def test_vite_spread_keeps_original_path_anchors_and_runtime_helper(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "ui/vitest.config.ts": """
                import { defineConfig } from 'vitest/config';
                import shared from '../shared/runner';
                export default defineConfig({
                    ...shared,
                    test: { ...shared.test, include: ['tests/**/*.test.ts'] }
                });
            """,
            "shared/runner.ts": r"""
                import { defineConfig } from 'vite';
                import react from '@vitejs/plugin-react';
                import svgr from 'vite-plugin-svgr';
                import tailwind from '@tailwindcss/vite';
                import { dirname, join } from 'node:path';
                import { fileURLToPath } from 'node:url';
                import Sequencer from './sequencer.mjs';
                const root = dirname(fileURLToPath(import.meta.url));
                export default defineConfig({
                    plugins: [react(), svgr({include: '**/*.svg?react'}), tailwind(),
                      {name: 'html-only', transformIndexHtml: html => html},
                      {name: 'build-only', apply: (_config, env) => env.command === 'build',
                       writeBundle() {}},
                      {name: 'dev-only', apply: 'serve', configureServer() {}}],
                    oxc: {jsx: {runtime: 'automatic'}}, esbuild: false, base: '/',
                    define: {'import.meta.env.CHANNEL': JSON.stringify('stable')},
                    server: {host: process.env.DEV_HOST || 'localhost'},
                    build: {sourcemap: true}, preview: {port: 7777},
                    resolve: {dedupe: ['react'], alias: {
                        '@docs': join(root, 'docs'),
                        ...Object.fromEntries(['z', 'a'].map(name => [
                            '@app/' + name, fileURLToPath(new URL('./src/' + name, import.meta.url)),
                        ])),
                    }},
                    test: {
                        environment: 'node', restoreMocks: true, clearMocks: true, mockReset: true,
                        unstubEnvs: true, unstubGlobals: true, css: {include: [/theme\.css/]},
                        sequence: {sequencer: Sequencer}, deps: {optimizer: {}}, coverage: {enabled: false},
                    },
                });
            """,
            "shared/sequencer.d.mts": "declare const Sequencer: unknown; export default Sequencer;",
            "shared/sequencer.mjs": "export default class Sequencer {}",
            "ui/tests/sample.test.ts": "export {};",
            "ui/other.test.ts": "export {};",
        },
    )
    (profile,) = _discover(universe, "ui")
    assert profile.incomplete_reason is None
    assert profile.files == ("ui/tests/sample.test.ts",)
    assert list(profile.aliases.items()) == [
        ("@docs", "shared/docs"),
        ("@app/z", "shared/src/z"),
        ("@app/a", "shared/src/a"),
    ]
    assert profile.inputs == ("shared/runner.ts", "shared/sequencer.mjs", "ui/vitest.config.ts")
    assert profile.config_sources == ("shared/runner.ts", "ui/vitest.config.ts")
    assert profile.native_reasons == ("custom-runner-sequencer",)


def test_playwright_projects_union_files_and_track_lifecycle_inputs(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "e2e/playwright.config.ts": r"""
                import { defineConfig } from '@playwright/test';
                import { args } from './runtime';
                export default defineConfig({
                    testDir: './specs',
                    globalSetup: './setup.ts',
                    outputDir: args.output,
                    webServer: process.env.WEB ? { command: args.run } : undefined,
                    projects: [
                        { name: 'setup', testMatch: /bootstrap\.ts$/ },
                        { name: 'browser', testMatch: '**/*.spec.ts', dependencies: ['setup'],
                          use: { baseURL: args.web } },
                        { name: 'alt', testDir: './alt', testIgnore: '**/ignore.spec.ts',
                          globalTeardown: './teardown.ts' },
                    ],
                });
            """,
            "e2e/runtime.ts": "export const args = process.env;",
            "e2e/setup.ts": "export {};",
            "e2e/teardown.ts": "export {};",
            "e2e/specs/bootstrap.ts": "export {};",
            "e2e/specs/page.spec.ts": "export {};",
            "e2e/specs/other.test.ts": "export {};",
            "e2e/alt/ignore.spec.ts": "export {};",
            "e2e/alt/page.spec.ts": "export {};",
        },
    )
    (profile,) = _discover(universe, "e2e")
    assert profile.incomplete_reason is None
    assert profile.files == (
        "e2e/alt/page.spec.ts",
        "e2e/specs/bootstrap.ts",
        "e2e/specs/page.spec.ts",
    )
    assert profile.inputs == (
        "e2e/playwright.config.ts",
        "e2e/runtime.ts",
        "e2e/setup.ts",
        "e2e/teardown.ts",
    )
    assert profile.config_sources == ("e2e/playwright.config.ts",)
    assert profile.native_reasons == ("playwright",)


@pytest.mark.parametrize(
    "options",
    [
        "define: { FLAG: process.env.FEATURE }",
        "resolve: { alias: { '@app': process.env.SOURCE } }",
        "test: { include: process.env.GLOBS?.split(',') }",
        "plugins: [{ name: 'unknown', resolveId() { return 'other'; } }]",
        "plugins: [{ name: 'unknown', apply: process.env.CI, transformIndexHtml() {} }]",
        "server: { host: mutateConfig() }",
        """plugins: [{ name: 'unknown', apply: 'serve',
            configureServer(server) { server.config.test = {}; } }]""",
    ],
)
def test_runner_config_rejects_unknown_runtime_expressions(tmp_path: Path, options: str) -> None:
    universe = _fixture(
        tmp_path,
        {
            "vitest.config.ts": f"""
                import {{ defineConfig }} from 'vitest/config';
                export default defineConfig({{ {options} }});
            """,
            "src/example.test.ts": "export {};",
        },
    )
    (profile,) = _discover(universe, "")
    assert profile.incomplete_reason
    assert profile.config_sources == ()
    assert profile.files == ("src/example.test.ts",)


def test_javascript_implicit_globals_do_not_shadow_runner_environment(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "tools/exit.mjs": "process.exitCode = 0;",
            "app/environment.test.ts": """
                import { test } from 'vitest';
                test('reads an environment value', () => process.env.APP_MODE);
            """,
            "app/implicit.test.mjs": """
                import { test } from 'vitest';
                process.exitCode = 0;
                test('reads an environment value', () => process.env.APP_MODE);
            """,
            "app/shadowed.test.ts": """
                import { test } from 'vitest';
                function read(process: {env: {MODE: string}}) { return process.env.MODE; }
                test('reads a regular argument', () => read({env: {MODE: 'sample'}}));
            """,
        },
    )
    scan = scan_dependencies(
        universe,
        tuple(sorted(universe.files)),
        Policy(),
        include_tests=True,
        use_cache=False,
    )
    for path in ("app/environment.test.ts", "app/implicit.test.mjs"):
        assert scan.runner_facts[path].native_reasons == ("environment-input",)
    assert scan.runner_facts["app/shadowed.test.ts"].native_reasons == ()


@pytest.mark.parametrize(
    ("coverage", "reason", "native"),
    [
        ("{ enabled: true, provider: 'istanbul' }", None, ("runner-coverage",)),
        ("{ enabled: false, provider: 'v8' }", None, ()),
        (
            "{ provider: 'custom', customProviderModule: './provider' }",
            "unsupported-runner-config",
            (),
        ),
    ],
)
def test_vitest_coverage_is_an_invocation_effect(
    tmp_path: Path, coverage: str, reason: str | None, native: tuple[str, ...]
) -> None:
    universe = _fixture(
        tmp_path,
        {
            "vitest.config.ts": f"""
                import {{ defineConfig }} from 'vitest/config';
                export default defineConfig({{ test: {{ coverage: {coverage} }} }});
            """,
            "example.test.ts": "export {};",
        },
    )
    (profile,) = _discover(universe, "")
    assert profile.incomplete_reason == reason
    assert profile.native_reasons == native


def test_finite_parameterized_registration_keeps_the_static_lane(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "app/finite.test.ts": """
                import { describe, test as check } from 'vitest';
                const expected = true;
                const rows = [{ label: 'first', expected: expected }, { label: 'second', expected: true }] as const;
                const group = 'bounded';
                export const first = rows[0].label;
                describe.each(['one', 'two'] as const)(`group ${group}`, () => {
                    (check.each(rows.map((row, index) => [index, row] as const)))('row %i', () => {});
                    check.for([['one'], ['two']])('row %s', () => {});
                    check.each([{ ...{ expected: true } }])('spread', () => {});
                    check('case ' + group, () => {});
                });
            """,
        },
    )
    scan = scan_dependencies(universe, tuple(universe.files), Policy(), include_tests=True)
    assert scan.runner_facts["app/finite.test.ts"].native_reasons == ()


@pytest.mark.parametrize(
    "registration",
    [
        "check.each(choices())('unknown', () => {});",
        "check.each([])('empty', () => {});",
        "check.each([1, , 2])('sparse', () => {});",
        "const rows = [1]; rows.push(2); check.each(rows)('mutated', () => {});",
        "const rows = [1]; rows[0] = 2; check.each(rows)('mutated', () => {});",
        "const rows = [1]; [rows[0]] = [2]; check.each(rows)('mutated', () => {});",
        "const rows = [1]; keep(rows); check.each(rows)('escaping', () => {});",
        "const row = { label: 'a' }; const rows = [row]; row.label = value(); check.each(rows)('$label', () => {});",
        "const row = { label: 'a' }; check.each([{ ...row }])('$label', () => {});",
        "const rows = [{ label: 'a' }]; keep(rows[0]); check.each(rows)('$label', () => {});",
        "const rows = [{ ...{ label: 'a' } }]; keep(rows[0].label); check.each(rows)('$label', () => {});",
        "const rows = [{ label: 'a' }]; for (const row of rows) keep(row); check.each(rows)('$label', () => {});",
        "const rows = [1]; export { rows }; check.each(rows)('exported', () => {});",
        "export const rows = [1]; check.each(rows)('exported', () => {});",
        "const rows = [1]; export default rows; check.each(rows)('exported', () => {});",
        "const rows = [1]; keep({ rows }); check.each(rows)('stored', () => {});",
        "let rows = [1]; check.each(rows)('mutable', () => {});",
        "const rows = [1]; check.each(rows.map(row => choose(row)))('dynamic row', () => {});",
        "const register = check.each([1]); register('escaping registrar', () => {});",
        "if (condition) check.each([1])('conditional', () => {});",
        "for (const row of choices()) check('loop', () => {});",
        "check(chooseTitle(), () => {});",
    ],
)
def test_uncertain_registration_stays_native(tmp_path: Path, registration: str) -> None:
    path = "app/uncertain.test.ts"
    universe = _fixture(
        tmp_path,
        {path: "import { test as check } from 'vitest';\n" + registration},
    )
    scan = scan_dependencies(universe, (path,), Policy(), include_tests=True)
    assert "dynamic-test-registration" in scan.runner_facts[path].native_reasons


def test_browser_network_calls_have_distinct_facts_from_network_modules(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "app/browser.ts": """
                export function read() {
                    fetch('/items');
                    globalThis.fetch('/items');
                    new window.WebSocket('ws://localhost');
                    new self['XMLHttpRequest']();
                    new EventSource('/events');
                }
                export function local(fetch: () => void, window: { WebSocket: () => void }) {
                    fetch();
                    window.WebSocket();
                }
            """,
            "app/node.ts": """
                import { fetch } from 'undici';
                import { get } from 'node:https';
                export function read() { fetch('https://example.test'); get('https://example.test'); }
            """,
            "app/local.ts": """
                export function local(fetch: () => void, globalThis: { EventSource: () => void }) {
                    fetch();
                    globalThis.EventSource();
                }
            """,
        },
    )
    scan = scan_dependencies(universe, tuple(sorted(universe.files)), Policy(), include_tests=True)
    browser = scan.runner_facts["app/browser.ts"]
    assert browser.network_globals == ("EventSource", "WebSocket", "XMLHttpRequest", "fetch")
    assert "network-input" not in browser.native_reasons
    node = scan.runner_facts["app/node.ts"]
    assert node.network_globals == ()
    assert node.native_reasons == ("network-input",)
    assert scan.runner_facts["app/local.ts"].network_globals == ()


def test_closed_for_of_and_local_helpers_register_static_tests(tmp_path: Path) -> None:
    path = "app/bounded.test.ts"
    universe = _fixture(
        tmp_path,
        {
            path: """
                import { describe, test } from 'vitest';
                const rows = ['one', 'two'] as const;
                function add(name: string) { test(name, () => {}); }
                const addGroup = (name: string) => {
                    const title = `group ${name}`;
                    test(title, () => {});
                };
                add('top level');
                describe('group', () => {
                    addGroup('nested');
                    add('second call');
                    for (const row of rows) {
                        const label = 'row ' + row;
                        for (const index of [0, 1]) test(`${label} ${index}`, () => {});
                    }
                });
            """,
        },
    )
    scan = scan_dependencies(universe, (path,), Policy(), include_tests=True)
    assert scan.runner_facts[path].native_reasons == ()


@pytest.mark.parametrize(
    "registration",
    [
        "for (const row of ['one']) { mutate(); check(row, () => {}); }",
        "for (const row of ['one']) { if (choose()) break; check(row, () => {}); }",
        "const rows = ['one']; pass(rows); for (const row of rows) check(row, () => {});",
        "for (const row of [{ label: 'a' }]) check('case', () => {});",
        "function add(name) { check(name, () => {}); } add(Date.now());",
        "const add = () => check('one', () => {}); callLater(add);",
        "const add = () => check('one', () => {}); add(); export { add };",
        "function add() { check('one', () => {}); } add(); export default add;",
        "function add() { check('one', () => {}); } add(); type R = typeof add;",
        "const add = () => check('one', chooseCallback()); add();",
        "for (const name of ['one']) check(name, chooseCallback());",
        "function add() { check('one', () => {}); add(); } add();",
        "const add = () => check('one', () => {}); if (choose()) add();",
        "check(`case ${Math.random()}`, () => {});",
    ],
)
def test_dynamic_loop_and_helper_inputs_stay_native(tmp_path: Path, registration: str) -> None:
    path = "app/dynamic.test.ts"
    universe = _fixture(
        tmp_path, {path: "import { test as check } from 'vitest';\n" + registration}
    )
    scan = scan_dependencies(universe, (path,), Policy(), include_tests=True)
    assert "dynamic-test-registration" in scan.runner_facts[path].native_reasons


@pytest.mark.parametrize(
    ("registration", "expected"),
    [
        (
            "const rows = [{ data: ['a'] }]; consume(rows[0].data[0]); test.each(rows)('case', () => {});",
            (),
        ),
        (
            "const rows = [{ label: 'a' }]; describe.each(rows)('suite', () => test('case', () => {}));",
            (),
        ),
        ("describe.each([1, 2].map(_ => 'row'))('suite', name => test('case', () => {}));", ()),
        (
            "const rows = [{ label: 'a' }]; "
            "describe.each(rows)('suite', row => { row.label = value(); test('case', () => {}); }); "
            "test.each(rows)('$label', () => {});",
            ("dynamic-test-registration",),
        ),
        (
            "describe.each([{ label: 'a' }])('suite', function () { test('case', () => {}); });",
            ("dynamic-test-registration",),
        ),
    ],
)
def test_table_values_may_reach_collection_only_as_primitives(
    tmp_path: Path, registration: str, expected: tuple[str, ...]
) -> None:
    path = "app/table.test.ts"
    universe = _fixture(
        tmp_path, {path: "import { describe, test } from 'vitest';\n" + registration}
    )
    scan = scan_dependencies(universe, (path,), Policy(), include_tests=True)
    assert scan.runner_facts[path].native_reasons == expected


@pytest.mark.parametrize("assignment", ["name = value()", "({ name } = values())"])
def test_helper_with_reassigned_parameter_stays_native(tmp_path: Path, assignment: str) -> None:
    path = "app/dynamic.test.ts"
    universe = _fixture(
        tmp_path,
        {
            path: f"""
              import {{ describe, test }} from 'vitest';
              function add(name: string) {{
                describe('group', () => {{
                  {assignment};
                  test(name, () => {{}});
                }});
              }}
              add('known');
            """,
        },
    )
    scan = scan_dependencies(universe, (path,), Policy(), include_tests=True)
    assert "dynamic-test-registration" in scan.runner_facts[path].native_reasons


def test_runtime_network_imports_retain_module_facts(tmp_path: Path) -> None:
    universe = _fixture(
        tmp_path,
        {
            "app/bare.ts": "import 'node:http';",
            "app/named.ts": "import { createServer } from 'node:http'; export { createServer };",
            "app/reexport.ts": "export * from 'axios';",
            "app/equals.cts": "import http = require('node:http'); export { http };",
            "app/type.ts": """
                import type { IncomingMessage } from 'node:http';
                import { type AxiosError } from 'axios';
                export type { Server } from 'node:http';
                export type { IncomingMessage, AxiosError };
            """,
        },
    )
    scan = scan_dependencies(universe, tuple(sorted(universe.files)), Policy(), include_tests=True)
    for path in ("app/bare.ts", "app/named.ts", "app/reexport.ts", "app/equals.cts"):
        assert scan.runner_facts[path].native_reasons == ("network-input",)
        assert scan.runner_facts[path].network_globals == ()
    assert scan.runner_facts["app/type.ts"].native_reasons == ()
