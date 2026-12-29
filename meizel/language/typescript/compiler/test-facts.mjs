// Source facts are deliberately independent of the package and runner profile that use them.
const PLAYWRIGHT = new Set(['@playwright/test', 'playwright/test']);
const CONFIG_RUNNERS = new Map([
  ['vitest/config', 'vitest'], ['vite', 'vite'],
  ...[...PLAYWRIGHT].map(name => [name, 'playwright']),
]);
const REGISTRATIONS = new Set(['test', 'it', 'describe', 'suite', 'bench']);
const MODIFIERS = new Map([
  ['skip', 'test-skip'], ['skipIf', 'test-skip'], ['runIf', 'test-skip'],
  ['only', 'test-only'], ['todo', 'test-todo'],
  ['fails', 'dynamic-test-registration'], ['each', 'dynamic-test-registration'],
  ['for', 'dynamic-test-registration'], ['extend', 'dynamic-test-registration'],
]);
const STATIC_MODIFIERS = new Set(['concurrent', 'sequential', 'shuffle']);
const FILE_READS = new Set([
  'access', 'accessSync', 'existsSync', 'lstat', 'lstatSync', 'open', 'openSync',
  'readFile', 'readFileSync', 'stat', 'statSync', 'readlink', 'readlinkSync',
]);
const DIRECTORY_READS = new Set([
  'createReadStream', 'glob', 'globSync', 'opendir', 'opendirSync', 'readdir', 'readdirSync',
  'realpath', 'realpathSync', 'watch', 'watchFile',
]);
const PROCESS_MODULES = new Set(['child_process', 'worker_threads', 'cluster']);
const NETWORK_MODULES = new Set([
  'http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'dns/promises',
  'undici', 'node-fetch', 'ws', 'axios',
]);
const NETWORK_GLOBALS = new Set(['fetch', 'WebSocket', 'XMLHttpRequest', 'EventSource']);
const BUILTIN_VITEST_EXCLUDES = ['**/node_modules/**', '**/.git/**'];

export function testFacts(ts, tree, checker) {
  const declarations = new Map();
  const native = new Set();
  const opaque = new Set();
  const sourceInputs = new Set();
  const cwdInputs = new Set();
  let runner = null;
  let configRunner = null;
  let configOptions = null;
  const symbol = id => checker.getSymbolAtLocation(id);
  const local = id => symbol(id)?.declarations?.some(decl => !decl.getSourceFile().isDeclarationFile);
  for (const node of tree.statements) {
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteralLike(node.moduleSpecifier) || node.importClause?.isTypeOnly) continue;
    const module = node.moduleSpecifier.text;
    const clause = node.importClause;
    const named = clause?.namedBindings;
    if (clause?.name) declarations.set(symbol(clause.name), {module, member: 'default'});
    if (named && ts.isNamespaceImport(named)) declarations.set(symbol(named.name), {module, member: ''});
    if (named && ts.isNamedImports(named)) {
      for (const elem of named.elements) {
        if (!elem.isTypeOnly) declarations.set(symbol(elem.name), {module, member: (elem.propertyName ?? elem.name).text});
      }
    }
    if (PLAYWRIGHT.has(module)) runner = 'playwright';
    else if (module === 'vitest') runner ??= 'vitest';
  }
  const inner = node => {
    while (node && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node)
      || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node))) node = node.expression;
    return node;
  };
  const literal = node => {
    node = inner(node);
    return node && ts.isStringLiteralLike(node) ? node.text : null;
  };
  const property = node => {
    if (ts.isPropertyAccessExpression(node)) return node.name.text;
    if (ts.isElementAccessExpression(node)) return literal(node.argumentExpression);
    return null;
  };
  const binding = expr => {
    expr = inner(expr);
    if (!expr) return undefined;
    if (ts.isIdentifier(expr)) return declarations.get(symbol(expr));
    if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
      const base = binding(expr.expression);
      const name = property(expr);
      if (base && name !== null) return {
        module: base.module, member: !base.member || base.member === 'default' ? name : base.member + '.' + name,
      };
    }
    return undefined;
  };
  const origin = (expr, name) => ts.isIdentifier(expr) && expr.text === name && !local(expr);
  const importMeta = (expr, name) => ts.isPropertyAccessExpression(expr) && expr.name.text === name
    && ts.isMetaProperty(expr.expression) && expr.expression.keywordToken === ts.SyntaxKind.ImportKeyword;
  function pathArgument(expr, seen = new Set()) {
    expr = inner(expr);
    if (!expr) return null;
    const plain = literal(expr);
    if (plain !== null) return {base: 'cwd', path: plain};
    if (importMeta(expr, 'dirname') || origin(expr, '__dirname')) return {base: 'source', path: '.'};
    if (ts.isIdentifier(expr)) {
      const decl = symbol(expr)?.valueDeclaration;
      if (decl && ts.isVariableDeclaration(decl) && decl.getSourceFile() === tree
        && decl.parent.flags & ts.NodeFlags.Const && !seen.has(decl)) {
        seen.add(decl);
        return pathArgument(decl.initializer, seen);
      }
    }
    if (ts.isCallExpression(expr)) {
      const callee = expr.expression;
      if (ts.isPropertyAccessExpression(callee) && origin(callee.expression, 'process')
        && callee.name.text === 'cwd' && !expr.arguments.length) return {base: 'cwd', path: '.'};
      const target = binding(callee);
      if (target && ['path', 'node:path'].includes(target.module) && ['join', 'resolve'].includes(target.member)
        && expr.arguments.length) {
        const first = pathArgument(expr.arguments[0], seen);
        const rest = expr.arguments.slice(1).map(literal);
        if (first && rest.every(part => part !== null && !part.startsWith('/'))) {
          return {base: first.base, path: [first.path, ...rest].join('/')};
        }
      }
    }
    if (ts.isNewExpression(expr) && origin(expr.expression, 'URL') && expr.arguments?.length === 2
      && importMeta(expr.arguments[1], 'url')) {
      const value = literal(expr.arguments[0]);
      if (value !== null && /^\.{1,2}\//.test(value) && !/[?#%]/.test(value)) return {base: 'source', path: value};
    }
    return null;
  }
  function registration(expr) {
    expr = inner(expr);
    if (!expr) return null;
    const imported = binding(expr);
    if (imported?.module === 'vitest' && REGISTRATIONS.has(imported.member)) {
      return {name: imported.member, reasons: []};
    }
    if (ts.isIdentifier(expr) && !local(expr) && REGISTRATIONS.has(expr.text)) {
      return {name: expr.text, reasons: []};
    }
    if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
      const base = registration(expr.expression);
      if (!base) return null;
      const name = property(expr);
      if (STATIC_MODIFIERS.has(name)) return base;
      return {...base, reasons: [...base.reasons, MODIFIERS.get(name) ?? 'dynamic-test-registration']};
    }
    if (ts.isCallExpression(expr) || ts.isTaggedTemplateExpression(expr)) {
      const base = registration(ts.isCallExpression(expr) ? expr.expression : expr.tag);
      if (base) return {...base, reasons: [...base.reasons, 'dynamic-test-registration']};
    }
    return null;
  }
  function registrationContext(node) {
    for (let current = node.parent; current && current !== tree; current = current.parent) {
      if (ts.isIfStatement(current) || ts.isConditionalExpression(current) || ts.isSwitchStatement(current)
        || ts.isIterationStatement(current, false) || ts.isTryStatement(current)) return false;
      if (ts.isBinaryExpression(current) && [ts.SyntaxKind.AmpersandAmpersandToken,
        ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(current.operatorToken.kind)) return false;
      if (ts.isFunctionLike(current)) {
        const parent = current.parent;
        const enclosing = ts.isCallExpression(parent) && registration(parent.expression);
        if (!enclosing || !['describe', 'suite'].includes(enclosing.name)
          || enclosing.reasons.length || !parent.arguments.includes(current)) return false;
      }
    }
    return true;
  }
  function registrationUsedAsValue(node) {
    let expr = node;
    for (;;) {
      const parent = expr.parent;
      if ((ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === expr) {
        expr = parent;
      } else if (ts.isParenthesizedExpression(parent) || ts.isAsExpression(parent)
        || ts.isSatisfiesExpression(parent) || ts.isNonNullExpression(parent)) {
        expr = parent;
      } else {
        return !(ts.isCallExpression(parent) && parent.expression === expr);
      }
    }
  }
  function visit(node) {
    if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier && literal(node.moduleSpecifier) === 'vitest'
      && (!node.exportClause || ts.isNamespaceExport(node.exportClause)
        || node.exportClause.elements.some(elem => !elem.isTypeOnly && REGISTRATIONS.has((elem.propertyName ?? elem.name).text)))) {
      native.add('dynamic-test-registration');
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = inner(node.expression);
      const known = binding(callee);
      const base = known?.module.replace(/^node:/, '');
      if (ts.isIdentifier(callee) && !local(callee) && NETWORK_GLOBALS.has(callee.text)
        || base && NETWORK_MODULES.has(base)
        || (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
          && ts.isIdentifier(callee.expression) && !local(callee.expression)
          && ['globalThis', 'window', 'self', 'global'].includes(callee.expression.text)
          && NETWORK_GLOBALS.has(property(callee))) native.add('network-input');
      if (base && PROCESS_MODULES.has(base)) native.add('process-input');
      if (base === 'fs' || base === 'fs/promises') {
        const member = known.member.replace(/^promises\./, '');
        if (FILE_READS.has(member)) {
          const target = pathArgument(node.arguments?.[0]);
          if (!target || !target.path || /^[\\/]|:|\\/.test(target.path)) opaque.add('typescript-unanchored-read');
          else (target.base === 'source' ? sourceInputs : cwdInputs).add(target.path);
        } else if (DIRECTORY_READS.has(member)) opaque.add('typescript-unanchored-read');
      }
      if (ts.isCallExpression(node)) {
        const registered = registration(callee);
        if (registered) {
          for (const reason of registered.reasons) native.add(reason);
          if (!registered.reasons.length && (literal(node.arguments[0]) === null || !registrationContext(node)
            || node.questionDotToken)) native.add('dynamic-test-registration');
        }
        if (origin(callee, 'require') || callee.kind === ts.SyntaxKind.ImportKeyword) {
          const module = literal(node.arguments[0])?.replace(/^node:/, '');
          if (PLAYWRIGHT.has(module)) runner = 'playwright';
          if (module === 'vitest') native.add('dynamic-test-registration');
          if (NETWORK_MODULES.has(module)) native.add('network-input');
          if (PROCESS_MODULES.has(module)) native.add('process-input');
          if (module === 'fs' || module === 'fs/promises') opaque.add('typescript-unanchored-read');
        }
      }
    }
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      if (ts.isIdentifier(node.expression) && origin(node.expression, 'process') && property(node) === 'env'
        || importMeta(node, 'env')) native.add('environment-input');
      const imported = binding(node);
      if (imported?.module === 'vitest' && REGISTRATIONS.has(imported.member) && registrationUsedAsValue(node)) {
        native.add('dynamic-test-registration');
      }
    }
    if (ts.isIdentifier(node) && declarations.has(symbol(node)) && !ts.isImportSpecifier(node.parent)) {
      const imported = declarations.get(symbol(node));
      if (imported?.module === 'vitest' && REGISTRATIONS.has(imported.member) && registrationUsedAsValue(node)) {
        native.add('dynamic-test-registration');
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  if (runner === 'playwright') native.add('playwright');

  function staticValue(expr) {
    expr = inner(expr);
    const text = literal(expr);
    if (text !== null) return text;
    switch (expr.kind) {
      case ts.SyntaxKind.TrueKeyword: return true;
      case ts.SyntaxKind.FalseKeyword: return false;
      case ts.SyntaxKind.NumericLiteral: return Number(expr.text);
    }
    const imported = binding(expr);
    if (imported?.module === 'vitest/config' && imported.member === 'configDefaults.exclude') {
      return BUILTIN_VITEST_EXCLUDES;
    }
    if (ts.isObjectLiteralExpression(expr)) {
      const options = Object.create(null);
      for (const entry of expr.properties) {
        if (!ts.isPropertyAssignment(entry) || !ts.isIdentifier(entry.name) && !ts.isStringLiteral(entry.name)
          || entry.name.text.startsWith('$') || entry.name.text === '__proto__') return null;
        options[entry.name.text] = staticValue(entry.initializer);
      }
      return options;
    }
    if (ts.isArrayLiteralExpression(expr)) {
      const values = [];
      for (const entry of expr.elements) {
        if (ts.isSpreadElement(entry)) {
          const imported = binding(entry.expression);
          if (imported?.module !== 'vitest/config' || imported.member !== 'configDefaults.exclude') return null;
          values.push(...BUILTIN_VITEST_EXCLUDES);
        } else values.push(staticValue(entry));
      }
      return values;
    }
    const path = ts.isCallExpression(expr) && pathArgument(expr);
    return path && path.base === 'source' ? {$configPath: path.path} : null;
  }
  const exported = tree.statements.find(statement => ts.isExportAssignment(statement) && !statement.isExportEquals);
  if (exported) {
    let expr = inner(exported.expression);
    if (ts.isCallExpression(expr)) {
      const callee = binding(expr.expression);
      if (callee?.member === 'defineConfig') configRunner = CONFIG_RUNNERS.get(callee.module) ?? null;
      expr = configRunner && expr.arguments.length === 1 ? inner(expr.arguments[0]) : null;
    }
    if (expr && ts.isObjectLiteralExpression(expr) && tree.statements.every(statement =>
      statement === exported || ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)
      || ts.isEmptyStatement(statement) || ts.isImportDeclaration(statement)
        && (statement.importClause?.isTypeOnly || ['path', 'node:path'].includes(literal(statement.moduleSpecifier))
          || CONFIG_RUNNERS.has(literal(statement.moduleSpecifier))))) configOptions = staticValue(expr);
  }
  return {
    runner, native_reasons: [...native].sort(), source_inputs: [...sourceInputs].sort(),
    cwd_inputs: [...cwdInputs].sort(), opaque_inputs: [...opaque].sort(), config_runner: configRunner,
    config_options: configOptions,
  };
}
