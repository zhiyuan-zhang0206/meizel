// The compiler is a tool-owned locked dependency. A failed batch never emits a partial clean result.
// See meizel/docs/checker/typescript.md.
import fs from 'node:fs';
import {ts} from './compiler.mjs';
import {project} from './project.mjs';
import {imports} from './imports.mjs';
import {restricted} from './restricted.mjs';
import {semantics} from './semantics.mjs';
import {testFacts} from './test-facts.mjs';

function main() {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const context = project(ts, input);
  if (input.dependencies) return produceDependencies(input, context);
  const tests = new Set(input.tests);
  const sources = [];
  for (const name of Object.keys(input.sources)) {
    const tree = context.program.getSourceFile(context.absolute(name));
    if (!tree) throw new Error(`${name}: compiler did not produce a source tree`);
    if (tree.parseDiagnostics.length) {
      throw new Error(tree.parseDiagnostics.map(error => `${name}:${tree.getLineAndCharacterOfPosition(error.start ?? 0).line + 1}: ${ts.flattenDiagnosticMessageText(error.messageText, '\n')}`).join('\n'));
    }
    const result = {path: name, facts: [], external: [], patches: [], purity: [], problems: [], exports: [], defined: [], ambient: [], casts: [], any: [], subsets: [], symbols: [], restricted: []};
    const index = imports(ts, context, tree, result);
    const full = !input.config.scopes.length || input.config.scopes.some(prefix => name === prefix || name.startsWith(prefix + '/'));
    if (full) {
      semantics(ts, context, tree, result, index, input.config, tests.has(name), input.ambient);
      restricted(ts, context, tree, result, index);
    }
    if (input.config.scopes.length) result.facts = result.facts.filter(fact => input.config.scopes.some(prefix => fact[0] === prefix || fact[0].startsWith(prefix + '/')));
    if (tests.has(name)) result.exports = null;
    for (const key of ['facts', 'external', 'patches', 'purity', 'problems', 'defined', 'ambient', 'casts', 'any', 'subsets', 'symbols', 'restricted']) {
      result[key] = [...new Map(result[key].map(value => [JSON.stringify(value), value])).values()];
    }
    sources.push(result);
  }
  process.stdout.write(JSON.stringify({version: 1, sources}) + '\n');
}
function produceDependencies(input, context) {
  const sources = {};
  for (const name of Object.keys(input.sources)) {
    const absolute = context.absolute(name);
    const tree = context.program.getSourceFile(absolute);
    if (!tree || tree.parseDiagnostics.length) {
      sources[name] = {error: 'invalid-typescript-source'};
      continue;
    }
    const facts = {specifiers: new Set(), dynamic: false};
    imports(ts, context, tree, undefined, facts);
    for (const ref of tree.referencedFiles) {
      facts.specifiers.add(ref.fileName.startsWith('.') ? ref.fileName : './' + ref.fileName);
    }
    for (const ref of tree.typeReferenceDirectives) {
      const name = ref.fileName.startsWith('@') ? ref.fileName.slice(1).replace('/', '__') : ref.fileName;
      facts.specifiers.add('@types/' + name);
    }
    const config = context.owningConfig(absolute);
    sources[name] = {
      ...(input.include_tests ? {runner_facts: testFacts(ts, tree, context.checker)} : {}),
      imports: [...facts.specifiers].map(spec => [spec, context.dependencyTargets(spec, absolute), context.localSpecifier(spec, absolute)]),
      dynamic: facts.dynamic,
      config: config ? context.relative(config) : null,
    };
  }
  process.stdout.write(JSON.stringify({
    sources, projects: Object.fromEntries(context.projects), invalid_projects: [...context.projectErrors],
  }) + '\n');
}
try { main(); } catch (error) { console.error(String(error)); process.exitCode = 1; }
