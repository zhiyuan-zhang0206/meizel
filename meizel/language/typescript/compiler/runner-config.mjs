// Interpret a bounded configuration expression language over the snapshot AST.
import path from 'node:path';

const unknown = Symbol('unknown config expression');
const runners = new Map([
  ['vitest/config', 'vitest'], ['vite', 'vite'],
  ['@playwright/test', 'playwright'], ['playwright/test', 'playwright'],
]);
const plugins = new Map([
  ['@vitejs/plugin-react', ['include', 'exclude', 'jsxImportSource', 'jsxRuntime', 'reactRefreshHost', 'fastRefresh']],
  ['@vitejs/plugin-react-swc', ['include', 'exclude', 'jsxImportSource', 'devTarget']],
  ['vite-plugin-svgr', ['include', 'exclude']],
  ['@tailwindcss/vite', []],
]);
const defaultExcludes = ['**/node_modules/**', '**/.git/**'];

export function runnerConfigReader(ts, context) {
  const cache = new Map();
  const active = new Set();
  const known = value => value !== unknown;
  const record = value => value && typeof value === 'object' && !Array.isArray(value);
  const marker = value => record(value) && Object.keys(value).some(key => key.startsWith('$'));
  const table = value => record(value) && !marker(value);
  const data = (value, allowRegex = false) => known(value) && (Array.isArray(value)
    ? value.every(entry => data(entry, allowRegex))
    : !record(value) || (marker(value)
      ? allowRegex && Object.hasOwn(value, '$regex')
      : Object.values(value).every(entry => data(entry, allowRegex))));
  const inner = node => {
    while (node && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node)
      || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node)
      || ts.isTypeAssertionExpression(node))) node = node.expression;
    return node;
  };
  const identifier = (expr, name) => ts.isIdentifier(expr) && expr.text === name;
  const prop = node => node && (ts.isIdentifier(node) || ts.isStringLiteral(node)) ? node.text : undefined;
  const safeKey = key => typeof key === 'string' && !key.startsWith('$') && key !== '__proto__';
  const meta = (node, key) => node && ts.isPropertyAccessExpression(node) && node.name.text === key
    && ts.isMetaProperty(node.expression) && node.expression.keywordToken === ts.SyntaxKind.ImportKeyword;
  function localSource(specifier, tree) {
    if (!specifier.startsWith('.')) return undefined;
    const exact = context.relative(path.resolve(path.dirname(tree.fileName), specifier));
    if (context.tracked.has(exact)) return exact;
    const resolved = context.resolve(specifier, tree.fileName);
    if (!resolved) return undefined;
    const relative = context.relative(resolved.resolvedFileName);
    return context.tracked.has(relative) ? relative : undefined;
  }

  function read(tree) {
    if (cache.has(tree)) return cache.get(tree);
    if (active.has(tree)) return null;
    const exported = tree.statements.find(stmt => ts.isExportAssignment(stmt) && !stmt.isExportEquals);
    if (!exported) return null;
    active.add(tree);
    const result = evaluate(tree, exported);
    active.delete(tree);
    cache.set(tree, result);
    return result;
  }

  function evaluate(tree, exported) {
    const inputs = new Set();
    const sources = new Set();
    const imports = new Map();
    const constants = new Map();
    const externalModules = new Set();
    const evaluating = new Set();
    const ownPath = context.relative(tree.fileName);
    const directory = path.posix.dirname(ownPath);
    let valid = true;

    for (const stmt of tree.statements) {
      if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
        if (stmt.importClause?.isTypeOnly) continue;
        const module = stmt.moduleSpecifier.text;
        const target = localSource(module, tree);
        if (target) inputs.add(target);
        else if (module.startsWith('.')) valid = false;
        else externalModules.add(module);
        if (!target && !stmt.importClause) valid = false;
        const clause = stmt.importClause;
        const named = clause?.namedBindings;
        if (clause?.name) imports.set(clause.name.text, {module, member: 'default', target});
        if (named && ts.isNamespaceImport(named)) imports.set(named.name.text, {module, member: '', target});
        if (named && ts.isNamedImports(named)) for (const elem of named.elements) {
          if (!elem.isTypeOnly) imports.set(elem.name.text, {module, member: (elem.propertyName ?? elem.name).text, target});
        }
      } else if (ts.isVariableStatement(stmt) && (stmt.declarationList.flags & ts.NodeFlags.Const)) {
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && decl.initializer) constants.set(decl.name.text, decl.initializer);
          else valid = false;
        }
      } else if (stmt !== exported && !ts.isEmptyStatement(stmt)
        && !ts.isTypeAliasDeclaration(stmt) && !ts.isInterfaceDeclaration(stmt)) {
        valid = false;
      }
    }

    function imported(node, locals = new Map()) {
      node = inner(node);
      if (node && ts.isIdentifier(node) && !locals.has(node.text)) return imports.get(node.text);
      if (!node || !ts.isPropertyAccessExpression(node)) return undefined;
      const base = imported(node.expression, locals);
      return base && {...base, member: !base.member || base.member === 'default'
        ? node.name.text : base.member + '.' + node.name.text};
    }

    const unbound = (node, name, locals) => identifier(node, name) && !locals.has(name)
      && !constants.has(name) && !imports.has(name);
    const builtin = (expr, owner, method, locals) => ts.isPropertyAccessExpression(expr)
      && unbound(expr.expression, owner, locals) && expr.name.text === method;
    const rooted = raw => {
      const normalized = path.posix.normalize(raw);
      return normalized === '..' || normalized.startsWith('../') || normalized.startsWith('/')
        ? unknown : {$repoPath: normalized === '.' ? '' : normalized.replace(/\/$/, '')};
    };
    const suffix = value => typeof value === 'string' && !/[\\:\0]/.test(value);
    function pathCall(expr, callee, args, locals) {
      if (['path', 'node:path'].includes(callee?.module)) {
        if (callee.member === 'dirname' && args.length === 1 && typeof args[0]?.$repoPath === 'string') {
          return rooted(path.posix.dirname(args[0].$repoPath));
        }
        if (['join', 'resolve'].includes(callee.member) && args.length) {
          const first = args[0]?.$repoPath;
          if (typeof first === 'string' && args.slice(1).every(item => suffix(item) && !item.startsWith('/'))) {
            return rooted(path.posix.join(first, ...args.slice(1)));
          }
          if (callee.member === 'join' && args.every(suffix)) return path.posix.join(...args);
        }
      }
      if (['url', 'node:url'].includes(callee?.module) && callee.member === 'fileURLToPath' && args.length === 1) {
        if (meta(inner(expr.arguments[0]), 'url')) return rooted(ownPath);
        if (typeof args[0]?.$fileUrl === 'string') return rooted(args[0].$fileUrl);
      }
      if (builtin(expr.expression, 'JSON', 'stringify', locals) && args.length === 1
        && data(args[0])) return JSON.stringify(args[0]);
      return unknown;
    }

    function sharedObject(node, locals) {
      const fields = [];
      let current = inner(node);
      while (ts.isPropertyAccessExpression(current)) {
        fields.unshift(current.name.text);
        current = inner(current.expression);
      }
      const reference = imported(current, locals);
      if (!reference?.target || reference.member !== 'default') return undefined;
      const dependency = context.program.getSourceFile(context.absolute(reference.target));
      const shared = dependency && !dependency.parseDiagnostics.length && read(dependency);
      if (!shared?.options) return unknown;
      let result = shared.options;
      for (const field of fields) {
        if (!table(result) || !Object.hasOwn(result, field)) return unknown;
        result = result[field];
      }
      if (!table(result)) return unknown;
      for (const file of shared.sources) sources.add(file);
      for (const file of shared.inputs) inputs.add(file);
      return result;
    }

    function middlewareHook(node) {
      node = inner(node);
      if (!node || !(ts.isMethodDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))
        || !node.body) return unknown;
      const name = node.parameters[0]?.name;
      function registration(statement) {
        if (!name || !ts.isIdentifier(name) || !ts.isCallExpression(statement) || statement.questionDotToken) return false;
        const callee = statement.expression;
        const middleware = ts.isPropertyAccessExpression(callee) && callee.name.text === 'use' && callee.expression;
        if (!middleware || !ts.isPropertyAccessExpression(middleware) || middleware.name.text !== 'middlewares'
          || !identifier(middleware.expression, name.text)) return false;
        const args = statement.arguments;
        const callback = args.length === 1 ? inner(args[0]) : args.length === 2
          && ts.isStringLiteral(args[0]) ? inner(args[1]) : undefined;
        return !!callback && (ts.isArrowFunction(callback) || ts.isFunctionExpression(callback));
      }
      if (!ts.isBlock(node.body)) return registration(node.body) ? {$middlewareHook: true} : unknown;
      const safe = node.body.statements.every(statement => {
        if (ts.isExpressionStatement(statement)) return registration(statement.expression);
        return ts.isVariableStatement(statement) && (statement.declarationList.flags & ts.NodeFlags.Const)
          && statement.declarationList.declarations.every(decl => ts.isIdentifier(decl.name)
            && !!decl.initializer && eagerSafe(decl.initializer));
      });
      return safe ? {$middlewareHook: true} : unknown;
    }

    function objectValue(expr, locals) {
      const result = Object.create(null);
      for (const entry of expr.properties) {
        if (ts.isSpreadAssignment(entry)) {
          const base = sharedObject(entry.expression, locals) ?? value(entry.expression, locals);
          if (!table(base)) return unknown;
          Object.assign(result, base);
          continue;
        }
        const key = prop(entry.name) ?? (entry.name && ts.isComputedPropertyName(entry.name)
          ? value(entry.name.expression, locals) : undefined);
        if (!safeKey(key)) return unknown;
        if (key === 'configureServer' || key === 'configurePreviewServer') {
          result[key] = middlewareHook(ts.isPropertyAssignment(entry) ? entry.initializer : entry);
        } else if (ts.isPropertyAssignment(entry)) result[key] = value(entry.initializer, locals);
        else if (ts.isShorthandPropertyAssignment(entry) && !entry.objectAssignmentInitializer) result[key] = value(entry.name, locals);
        else if (ts.isMethodDeclaration(entry) && entry.body) result[key] = {$hook: true};
        else return unknown;
      }
      return result;
    }

    function call(expr, locals) {
      if (expr.questionDotToken) return unknown;
      const callee = imported(expr.expression, locals);
      if (callee?.member === 'defineConfig' && runners.has(callee.module) && expr.arguments.length === 1) {
        return value(expr.arguments[0], locals);
      }
      const args = expr.arguments.map(arg => value(arg, locals));
      if (plugins.has(callee?.module) && callee.member === 'default' && args.length <= 1
        && (args.length === 0 || table(args[0]) && data(args[0], true)
          && Object.keys(args[0]).every(key => plugins.get(callee.module).includes(key)))) {
        return {$plugin: callee.module};
      }
      if (builtin(expr.expression, 'Object', 'fromEntries', locals) && args.length === 1 && Array.isArray(args[0])) {
        if (!args[0].every(row => Array.isArray(row) && row.length === 2 && safeKey(row[0]) && known(row[1]))) return unknown;
        return Object.fromEntries(args[0]);
      }
      if (ts.isPropertyAccessExpression(expr.expression) && expr.expression.name.text === 'map' && expr.arguments.length === 1) {
        const array = value(expr.expression.expression, locals);
        const fn = inner(expr.arguments[0]);
        if (!Array.isArray(array) || array.length > 256 || !ts.isArrowFunction(fn)
          || fn.parameters.length !== 1 || !ts.isIdentifier(fn.parameters[0].name) || ts.isBlock(fn.body)
          || fn.parameters[0].initializer || fn.parameters[0].dotDotDotToken || fn.modifiers?.length) return unknown;
        return array.map(item => value(fn.body, new Map([...locals, [fn.parameters[0].name.text, item]])));
      }
      return pathCall(expr, callee, args, locals);
    }

    function value(node, locals = new Map()) {
      const expr = inner(node);
      if (!expr) return unknown;
      if (ts.isStringLiteralLike(expr)) return expr.text;
      if (ts.isNumericLiteral(expr)) {
        const number = Number(expr.text.replaceAll('_', ''));
        return Number.isFinite(number) ? number : unknown;
      }
      if (ts.isRegularExpressionLiteral(expr)) {
        const end = expr.text.lastIndexOf('/');
        return {$regex: expr.text.slice(1, end), $flags: expr.text.slice(end + 1)};
      }
      if (expr.kind === ts.SyntaxKind.TrueKeyword) return true;
      if (expr.kind === ts.SyntaxKind.FalseKeyword) return false;
      if (expr.kind === ts.SyntaxKind.NullKeyword) return null;
      if (meta(expr, 'dirname') || unbound(expr, '__dirname', locals)) return rooted(directory);
      if (ts.isIdentifier(expr)) {
        if (locals.has(expr.text)) return locals.get(expr.text);
        if (constants.has(expr.text) && !evaluating.has(expr.text)) {
          evaluating.add(expr.text);
          const result = value(constants.get(expr.text), locals);
          evaluating.delete(expr.text);
          return result;
        }
      }
      const binding = imported(expr, locals);
      if (binding?.module === 'vitest/config' && binding.member === 'configDefaults.exclude') return defaultExcludes;
      if (binding?.target) return {$localRef: binding.target};
      if (ts.isObjectLiteralExpression(expr)) return objectValue(expr, locals);
      if (ts.isArrayLiteralExpression(expr)) {
        const array = [];
        for (const item of expr.elements) {
          if (ts.isSpreadElement(item)) {
            const spread = value(item.expression, locals);
            if (!Array.isArray(spread)) return unknown;
            array.push(...spread);
          } else array.push(value(item, locals));
        }
        return array;
      }
      if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        const left = value(expr.left, locals), right = value(expr.right, locals);
        if (typeof left === 'string' && typeof right === 'string') return left + right;
      }
      if (ts.isNewExpression(expr) && unbound(expr.expression, 'URL', locals)
        && expr.arguments?.length === 2 && meta(inner(expr.arguments[1]), 'url')) {
        const relative = value(expr.arguments[0], locals);
        if (suffix(relative) && !/[?#%]/.test(relative) && !relative.startsWith('/')) {
          const resolved = rooted(path.posix.join(directory, relative));
          return known(resolved) ? {$fileUrl: resolved.$repoPath} : unknown;
        }
      }
      if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
        const binary = inner(expr.body);
        if (!ts.isBinaryExpression(binary)) return {$hook: true};
        const check = inner(binary.left);
        const env = expr.parameters[1]?.name;
        if (binary.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken
          && ts.isPropertyAccessExpression(check) && check.name.text === 'command' && env
          && ts.isIdentifier(env) && identifier(check.expression, env.text)
          && ts.isStringLiteral(binary.right) && ['build', 'serve'].includes(binary.right.text)) {
          return {$apply: binary.right.text};
        }
        return {$hook: true};
      }
      if (ts.isCallExpression(expr)) return call(expr, locals);
      return unknown;
    }

    function eagerSafe(node) {
      if (ts.isFunctionLike(node)) {
        return !node.name || !ts.isComputedPropertyName(node.name) || eagerSafe(node.name.expression);
      }
      if (ts.isBinaryExpression(node)
        && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment
        && node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) return false;
      if (ts.isDeleteExpression(node) || ts.isPostfixUnaryExpression(node)
        || ts.isAwaitExpression(node) || ts.isTaggedTemplateExpression(node)
        || ts.isPrefixUnaryExpression(node) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(node.operator)) return false;
      if (ts.isNewExpression(node) && (!unbound(node.expression, 'URL', new Map())
        || node.arguments?.length !== 2 || !meta(inner(node.arguments[1]), 'url'))) return false;
      if (ts.isCallExpression(node)) {
        const callee = imported(node.expression);
        const expr = inner(node.expression);
        const locals = new Map();
        const pathHelper = ['path', 'node:path'].includes(callee?.module)
          && ['dirname', 'join', 'resolve'].includes(callee.member);
        const urlHelper = ['url', 'node:url'].includes(callee?.module) && callee.member === 'fileURLToPath';
        const pureCall = pathHelper || urlHelper || callee?.member === 'defineConfig' && runners.has(callee.module)
          || callee?.member === 'default' && plugins.has(callee.module)
          || builtin(expr, 'JSON', 'stringify', locals)
          || builtin(expr, 'Object', 'fromEntries', locals) || builtin(expr, 'Object', 'entries', locals)
          || unbound(expr, 'String', locals);
        if (!pureCall) {
          if (!ts.isPropertyAccessExpression(expr)) return false;
          const method = expr.name.text;
          if (method === 'trim' && /^process\.env\.[\w$]+$/.test(expr.expression.getText(tree)) && !node.arguments.length) return true;
          if (method === 'padStart' && ts.isCallExpression(expr.expression)
            && unbound(expr.expression.expression, 'String', locals)) {
            return eagerSafe(expr.expression) && node.arguments.every(eagerSafe);
          }
          const arrayFrom = builtin(expr, 'Array', 'from', locals);
          const map = ['map', 'flatMap'].includes(method) && (
            ts.isArrayLiteralExpression(inner(expr.expression)) || ts.isCallExpression(expr.expression)
            && builtin(expr.expression.expression, 'Object', 'entries', locals)
          );
          const callback = node.arguments[arrayFrom ? 1 : 0];
          if (!arrayFrom && !map || !callback || !ts.isArrowFunction(callback) || ts.isBlock(callback.body)
            || !eagerSafe(callback.body)) return false;
        }
      }
      let safe = true;
      ts.forEachChild(node, child => { if (safe && !eagerSafe(child)) safe = false; });
      return safe;
    }

    const expression = inner(exported.expression);
    const callee = ts.isCallExpression(expression) && imported(expression.expression);
    const runner = callee?.member === 'defineConfig' ? runners.get(callee.module) : undefined;
    if (runner !== 'playwright' && [...externalModules].some(module => !runners.has(module) && !plugins.has(module)
      && !['node:path', 'path', 'node:url', 'url', 'node:fs', 'fs'].includes(module))) valid = false;
    if (runner !== 'playwright' && (!eagerSafe(expression) || [...constants.values()].some(expr => !eagerSafe(expr)))) {
      valid = false;
    }
    const options = valid ? value(expression) : unknown;
    if (!table(options)) return {runner, options: null, inputs, sources};
    sources.add(ownPath);
    return {runner, options, inputs, sources};
  }

  return tree => {
    const result = read(tree);
    if (!result) return {};
    return {
      ...(result.runner ? {config_runner: result.runner} : {}),
      config_options: {
        ...(result.options ?? {$configInvalid: true}),
        $configSources: [...result.sources].sort(),
        $configInputs: [...result.inputs].sort(),
      },
    };
  };
}

// Used by the producer's JSON serialization to preserve an unresolved expression as a value
// distinct from a literal null, including inside dynamic dev-only or Playwright runtime options.
export const encodeConfigExpression = (_key, value) => value === unknown ? {$unknown: true} : value;
