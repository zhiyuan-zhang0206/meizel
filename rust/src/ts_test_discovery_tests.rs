use super::super::ts_test_facts::scan_test_facts;
use super::*;
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use std::path::PathBuf;

fn scan_config_and_sources(files: &[(&str, &str)], explicit: &[String]) -> TypeScriptTestCatalog {
    let mut paths = files
        .iter()
        .map(|(path, _)| (*path).to_owned())
        .collect::<Vec<_>>();
    paths.sort();
    let universe = Universe::from_parts(PathBuf::from("/synthetic"), Vec::new(), paths);
    let mut scan = TypeScriptDependencies::default();
    for (path, text) in files {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, text, SourceType::from_path(path).unwrap()).parse();
        assert!(parsed.diagnostics.is_empty());
        let semantic = SemanticBuilder::new()
            .with_build_nodes(true)
            .build(&parsed.program);
        scan.runner_facts.insert(
            (*path).to_owned(),
            scan_test_facts(&parsed.program, &semantic.semantic),
        );
    }
    discover_typescript_tests(&universe, &["ui".to_owned()], &scan, explicit)
}

#[test]
fn runner_profiles_distinguish_configs_and_registration_bindings() {
    let catalog = scan_config_and_sources(
        &[
            (
                "ui/cfg/vitest.config.mts",
                r#"
            import path from "node:path";
            import { configDefaults as defaults, defineConfig as config } from "vitest/config";
            export default config({
                resolve: { alias: { "@": path.resolve(import.meta.dirname, "../src") } },
                test: { exclude: [...defaults.exclude, "src/**/flaky/**"],
                        setupFiles: ["./cfg/setup.ts"], globals: false }
            });
        "#,
            ),
            (
                "ui/cfg/vitest.flaky.config.mts",
                r#"
            import { defineConfig } from "vitest/config";
            export default defineConfig({
                test: { include: ["src/**/flaky/**/*.test.{ts,tsx}"], fileParallelism: false }
            });
        "#,
            ),
            ("ui/cfg/setup.ts", ""),
            (
                "ui/src/a.test.ts",
                r#"
            import { describe, test as check } from "vitest";
            describe("suite", () => check("runs", () => {}));
            function unrelated(check: { skip: () => void }) { check.skip(); }
        "#,
            ),
            (
                "ui/src/b.spec.ts",
                r#"
            import { it as check } from "vitest";
            check.skipIf(true)("conditional", () => {});
            check.only("focused", () => {});
            check.todo("later");
            check.skip("skipped", () => {});
            for (const label of ["one"]) check(label, () => {});
        "#,
            ),
            (
                "ui/src/browser.spec.ts",
                r#"
            import { test } from "@playwright/test";
            test("browser", async ({ page }) => { await page.goto("/"); });
        "#,
            ),
            (
                "ui/src/flaky/c.test.tsx",
                "import { test } from 'vitest'; test('race', () => {});",
            ),
        ],
        &[],
    );
    let main = catalog
        .profiles
        .iter()
        .find(|p| p.config.as_deref() == Some("ui/cfg/vitest.config.mts"))
        .unwrap();
    assert_eq!(main.incomplete_reason, None);
    assert_eq!(
        main.files,
        [
            "ui/src/a.test.ts",
            "ui/src/b.spec.ts",
            "ui/src/browser.spec.ts"
        ]
    );
    assert_eq!(main.inputs, ["ui/cfg/setup.ts", "ui/cfg/vitest.config.mts"]);
    let flaky = catalog
        .profiles
        .iter()
        .find(|p| p.config.as_deref() == Some("ui/cfg/vitest.flaky.config.mts"))
        .unwrap();
    assert_eq!(flaky.incomplete_reason, None);
    assert_eq!(flaky.files, ["ui/src/flaky/c.test.tsx"]);
    assert!(!catalog.native_reasons.contains_key("ui/src/a.test.ts"));
    assert_eq!(
        catalog.native_reasons["ui/src/b.spec.ts"],
        [
            "dynamic-test-registration",
            "test-only",
            "test-skip",
            "test-todo"
        ]
    );
    assert!(catalog.native_reasons["ui/src/browser.spec.ts"].contains(&"playwright"));
}

#[test]
fn dynamic_runner_config_keeps_its_candidate_and_full_reason() {
    let catalog = scan_config_and_sources(
        &[
            (
                "runner.mts",
                r#"
            import { defineConfig } from "vitest/config";
            export default defineConfig(() => ({ test: { include: process.env.GLOBS?.split(",") } }));
        "#,
            ),
            (
                "src/a.test.ts",
                "import { test } from 'vitest'; test('defined', () => {});",
            ),
        ],
        &["runner.mts".to_owned()],
    );
    let profile = catalog
        .profiles
        .iter()
        .find(|p| p.config.as_deref() == Some("runner.mts"))
        .unwrap();
    assert_eq!(profile.package, "");
    assert_eq!(profile.incomplete_reason, Some("unsupported-runner-config"));
    assert_eq!(profile.files, ["src/a.test.ts"]);
}

#[test]
fn imported_config_preserves_anchors_order_and_lifecycle_inputs() {
    let catalog = scan_config_and_sources(
        &[
            (
                "shared/base.ts",
                r#"
                import { defineConfig } from "vite";
                import { dirname, join } from "node:path";
                import { fileURLToPath } from "node:url";
                import react from "@vitejs/plugin-react";
                import Sequencer from "./order.mjs";
                const here = dirname(fileURLToPath(import.meta.url));
                export default defineConfig({
                    plugins: [react()],
                    resolve: { alias: {
                        "prefix/item": join(here, "item"),
                        "prefix": join(here, "base"),
                        ...Object.fromEntries(["x", "y"].map((name) => [
                            "shared/" + name,
                            fileURLToPath(new URL("./src/" + name, import.meta.url)),
                        ])),
                    }, dedupe: ["react"] },
                    test: { sequence: { sequencer: Sequencer }, css: { include: [/style\.css/] } },
                });
            "#,
            ),
            (
                "ui/vitest.config.ts",
                r#"
                import { defineConfig } from "vitest/config";
                import { resolve } from "node:path";
                import shared from "../shared/base";
                export default defineConfig({
                    ...shared,
                    test: { ...shared.test, restoreMocks: true, alias: {
                        "prefix": resolve(__dirname, "override"),
                        "extra": resolve(__dirname, "src"),
                    } },
                });
            "#,
            ),
            ("shared/order.mjs", "export default class Order {}"),
            ("shared/order.d.mts", "export default class Declaration {}"),
            ("ui/selected.test.ts", ""),
        ],
        &[],
    );
    let profile = catalog
        .profiles
        .iter()
        .find(|profile| profile.package == "ui")
        .unwrap();
    assert_eq!(profile.incomplete_reason, None);
    assert_eq!(
        profile.config_sources,
        ["shared/base.ts", "ui/vitest.config.ts"]
    );
    assert_eq!(
        profile.inputs,
        ["shared/base.ts", "shared/order.mjs", "ui/vitest.config.ts"]
    );
    assert_eq!(profile.native_reasons, ["custom-runner-sequencer"]);
    assert_eq!(
        profile
            .aliases
            .iter()
            .map(|(name, target)| (name.as_str(), target.as_str()))
            .collect::<Vec<_>>(),
        [
            ("prefix/item", "shared/item"),
            ("prefix", "ui/override"),
            ("shared/x", "shared/src/x"),
            ("shared/y", "shared/src/y"),
            ("extra", "ui/src")
        ]
    );
}

#[test]
fn playwright_projects_collect_independently_and_keep_native_inputs() {
    let catalog = scan_config_and_sources(
        &[
            (
                "ui/playwright.config.ts",
                r#"
                import { defineConfig } from "@playwright/test";
                import { urls } from "./host.ts";
                export default defineConfig({
                    testDir: "./main",
                    use: { baseURL: urls.web, trace: process.env.CI ? "off" : "on" },
                    globalSetup: "./start.ts",
                    projects: [
                        { name: "main", testMatch: /main\/.*\.spec\.ts$/ },
                        { name: "extra", testDir: "./extra", testMatch: "**/*.test.ts",
                          testIgnore: "**/excluded.test.ts", globalTeardown: "./stop.ts",
                          dependencies: ["main"] },
                    ],
                });
            "#,
            ),
            ("ui/host.ts", "export const urls = process.env;"),
            ("ui/start.ts", ""),
            ("ui/stop.ts", ""),
            ("ui/main/first.spec.ts", ""),
            ("ui/main/second.test.ts", ""),
            ("ui/extra/third.test.ts", ""),
            ("ui/extra/excluded.test.ts", ""),
        ],
        &[],
    );
    let profile = catalog
        .profiles
        .iter()
        .find(|profile| profile.runner == "playwright")
        .unwrap();
    assert_eq!(profile.incomplete_reason, None);
    assert_eq!(
        profile.files,
        ["ui/extra/third.test.ts", "ui/main/first.spec.ts"]
    );
    assert_eq!(profile.config_sources, ["ui/playwright.config.ts"]);
    assert_eq!(
        profile.inputs,
        [
            "ui/host.ts",
            "ui/playwright.config.ts",
            "ui/start.ts",
            "ui/stop.ts"
        ]
    );
    assert_eq!(profile.native_reasons, ["playwright"]);
}

#[test]
fn only_recognized_plugin_effects_and_static_runner_options_are_admitted() {
    let cases = [
        (
            r#"plugins: [{name:"dev",apply:"serve",configureServer(server){server.middlewares.use("/dev", () => fs.readFileSync("dev.cfg"))}}], server: {port:process.env.PORT}"#,
            true,
        ),
        (
            r#"plugins: [{name:"unknown",apply:"serve",transform(code){return code}}]"#,
            false,
        ),
        (
            r#"plugins: [{name:"dev",apply:"serve",configureServer(server){server.config.resolve.alias=[]}}]"#,
            false,
        ),
        (
            r#"test: { include: process.env.FILTERS?.split(",") }"#,
            false,
        ),
        (r#"define: { KEY: process.env.VALUE }"#, false),
        (
            r#"plugins: [{name:"dev",apply:"serve",configureServer(){fs.readFileSync("dev.cfg")}}]"#,
            false,
        ),
        (
            r#"test: { coverage: { provider: "custom", customProviderModule: "./custom" } }"#,
            false,
        ),
        (
            r#"test: { coverage: { provider: "v8", reporter: ["text"] } }"#,
            true,
        ),
        (r#"resolve: { alias: { x: process.env.TARGET } }"#, false),
    ];
    for (options, complete) in cases {
        let config = format!(
            "import {{defineConfig}} from 'vitest/config'; import fs from 'node:fs'; export default defineConfig({{{options}}});"
        );
        let catalog = scan_config_and_sources(
            &[("ui/vitest.config.ts", &config), ("ui/check.test.ts", "")],
            &[],
        );
        let profile = catalog
            .profiles
            .iter()
            .find(|profile| profile.package == "ui")
            .unwrap();
        assert_eq!(profile.incomplete_reason.is_none(), complete, "{options}");
    }
}

#[test]
fn unknown_spread_can_replace_a_discovery_property() {
    let catalog = scan_config_and_sources(
        &[
            (
                "ui/vitest.config.ts",
                r#"
                import {defineConfig} from "vitest/config";
                const selection = {
                    include: ["ordinary.test.ts"],
                    ...(process.env.CI ? { include: ["alternative.test.ts"] } : {}),
                };
                export default defineConfig({ test: { include: selection.include } });
            "#,
            ),
            ("ui/ordinary.test.ts", ""),
            ("ui/alternative.test.ts", ""),
        ],
        &[],
    );
    let profile = catalog
        .profiles
        .iter()
        .find(|profile| profile.package == "ui")
        .unwrap();
    assert_eq!(profile.incomplete_reason, Some("unsupported-runner-config"));
    assert_eq!(profile.files.len(), 2);
}
