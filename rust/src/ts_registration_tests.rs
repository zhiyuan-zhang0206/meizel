use super::{SourceTestFacts, scan_test_facts};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;

fn facts(text: &str) -> SourceTestFacts {
    let allocator = Allocator::default();
    let source = format!("import {{ describe, test }} from 'vitest';\n{text}");
    let parsed = Parser::new(&allocator, &source, SourceType::ts()).parse();
    assert!(parsed.diagnostics.is_empty(), "{text}");
    let model = SemanticBuilder::new()
        .with_build_nodes(true)
        .build(&parsed.program);
    assert!(model.diagnostics.is_empty(), "{text}");
    scan_test_facts(&parsed.program, &model.semantic)
}

#[test]
fn closed_registration_expands_finite_rows() {
    for source in [
        "describe.each(['one', 'two'])('group %s', () => test.for([[1], [2]])('row %s', () => {}));",
        "const rows = [{ ...{name: 'one'} }, {name: 'two'}];
         test.each(rows.map((entry, index) => [index, entry] as const))('row %s', () => {});",
        "const rows = ['one', 'two'] as const;
         for (const name of rows) {
           const title = 'group ' + name;
           for (const index of [0, 1]) test(`${title} ${index}`, () => {});
         }",
        "function register(title: string) { test(title, () => {}); } register('one'); register('two');",
        "const register = (name: string) => { const title = 'case ' + name; test(title, () => {}); };
         describe('suite', () => register('one'));",
        "function check() {} function register() { test('case', check); } register();",
        "const rows = [{ name: 'one', nested: ['two'] }];
         consume(rows[0]!.name); consume(rows[0]!.nested[0]);
         test.each(rows)('$name', () => {});",
        "const rows = ['one']; consume(rows[0]); test.each(rows)('%s', () => {});",
        "const rows = [{ name: 'one' }];
         describe.each(rows)('row', () => test('case', () => {})); test.each(rows)('$name', () => {});",
        "describe.each(['one'])('row', (_row) => test('case', () => {}));",
        "describe.each(['one'].map(_row => 'two'))('row', (_row) => test('case', () => {}));",
    ] {
        assert_eq!(facts(source).native_reasons, Vec::<&str>::new(), "{source}");
    }
}

#[test]
fn open_registration_retains_native_classification() {
    for source in [
        "test.each(loadRows())('row %s', () => {});",
        "test.each(['one'].map(row => makeRow(row)))('row %s', () => {});",
        "const register = test.each(['one']); register('row %s', () => {});",
        "const rows = ['one']; test.each(rows)('row %s', () => {}); rows.push('two');",
        "const rows = ['one']; [rows[0]] = values(); test.each(rows)('row %s', () => {});",
        "test.each(['one']).each(['two'])('row %s', () => {});",
        "const rows = ['one']; test.each(rows)('row %s', () => {}); export { rows };",
        "const rows = [{name: 'one'}]; consume({rows}); test.each(rows)('row %s', () => {});",
        "test.each([{__proto__: null, name: 'one'}])('row %s', () => {});",
        "const row = { name: 'one' }; const rows = [row];
         row.name = randomName(); test.each(rows)('$name', () => {});",
        "const row = { name: 'one' }; test.each([{...row}])('$name', () => {});",
        "const rows = [{ name: 'one' }]; consume(rows[0]); test.each(rows)('$name', () => {});",
        "const rows = [{ nested: {name: 'one'} }]; consume(rows[0].nested);
         test.each(rows)('row', () => {});",
        "const rows = [{ name: 'one' }]; rows[0].name = randomName();
         test.each(rows)('$name', () => {});",
        "const rows = [{ name: 'one' }]; for (const row of rows) consume(row);
         test.each(rows)('$name', () => {});",
        "for (const row of [{name: 'one'}]) test('case', () => consume(row));",
        "const rows = [{ name: 'one' }];
         describe.each(rows)('row', row => { row.name = randomName(); test('case', () => {}); });
         test.each(rows)('$name', () => {});",
        "describe.each([{ name: 'one' }])('row', function () { test('case', () => {}); });",
        "describe.each(['one'].map(row => [row]))('row', (_row) => test('case', () => {}));",
        "const rows = loadRows(); for (const row of rows) test('row', () => {});",
        "for (const row of ['one']) { if (Math.random()) continue; test(row, () => {}); }",
        "for (const row of ['one']) test(row, chooseCallback());",
        "function register() { test('one', () => {}); } register(); export default register;",
        "function register() { test('one', () => {}); } register(); export { register };",
        "function register() { test('one', () => {}); } register(); type Callback = typeof register;",
        "function register(title: string) { test(title, () => {}); } register(Date.now().toString());",
        "function register() { test('one', chooseCallback()); } register();",
        "function register() { test('one', () => {}); } whenReady(register); register();",
        "function register() { test('one', () => {}); register(); } register();",
        "function register(title: string) {
           describe('suite', () => { title = dynamic(); test(title, () => {}); });
         } register('one');",
        "test(`row ${Math.random()}`, () => {});",
    ] {
        assert_eq!(
            facts(source).native_reasons,
            ["dynamic-test-registration"],
            "{source}"
        );
    }
    assert_eq!(
        facts("test.skip.each(['a'])('case', () => {}); test.only('case', () => {}); test.todo('case');")
            .native_reasons,
        ["test-only", "test-skip", "test-todo"],
    );
}

#[test]
fn browser_api_facts_and_node_network_imports_are_independent() {
    let browser = facts(
        "test('browser', () => { window.fetch('/'); fetch('/'); new globalThis.WebSocket('/');
         new self['XMLHttpRequest'](); new EventSource('/'); });
         function local(fetch: () => void) { fetch(); }",
    );
    assert!(browser.native_reasons.is_empty());
    assert_eq!(
        browser.network_globals,
        ["EventSource", "WebSocket", "XMLHttpRequest", "fetch"]
    );
    for source in [
        "import 'node:http';",
        "import {} from 'node:http';",
        "import { type Agent, request } from 'node:http';",
        "import axios from 'axios';",
        "export { request } from 'node:http';",
        "export * from 'axios';",
        "import network = require('node:http');",
    ] {
        assert_eq!(facts(source).native_reasons, ["network-input"], "{source}");
    }
    for source in [
        "import type { Agent } from 'node:http';",
        "import { type Agent } from 'node:http';",
        "export { type Agent } from 'node:http';",
        "export type * from 'axios';",
    ] {
        assert!(facts(source).native_reasons.is_empty(), "{source}");
    }
    assert_eq!(
        facts("import 'node:http'; test('browser', () => fetch('/'));").network_globals,
        ["fetch"],
    );
}
