// Source facts are deliberately independent of the package and runner profile that use them.
const PLAYWRIGHT = new Set(['@playwright/test', 'playwright/test']);
const REGISTRATIONS = new Set(['test', 'it', 'describe', 'suite', 'bench']);
const MODIFIERS = new Map([
  ['skip', 'test-skip'], ['skipIf', 'test-skip'], ['runIf', 'test-skip'],
  ['only', 'test-only'], ['todo', 'test-todo'],
  ['fails', 'dynamic-test-registration'], ['extend', 'dynamic-test-registration'],
]);
const PARAMETERIZERS = new Set(['each', 'for']);
const EXPRESSION_BUDGET = 8192;
const EXPRESSION_DEPTH = 32;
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

export function testFacts(ts, tree, checker) {
  const declarations = new Map();
  const native = new Set();
  const networkGlobals = new Set();
  const opaque = new Set();
  const sourceInputs = new Set();
  const cwdInputs = new Set();
  let runner = null;
  const symbol = id => checker.getSymbolAtLocation(id);
  // A program's implicit JavaScript globals can merge across files. Only actual lexical
  // declarations in this source shadow a runtime global for the per-file scanner.
  const local = id => !tree.isDeclarationFile && symbol(id)?.declarations?.some(decl =>
    decl.getSourceFile() === tree && !ts.isIdentifier(decl));
  for (const node of tree.statements) {
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteralLike(node.moduleSpecifier) || node.importClause?.isTypeOnly) continue;
    const module = node.moduleSpecifier.text;
    const clause = node.importClause;
    const named = clause?.namedBindings;
    const onlyTypes = !clause?.name && named && ts.isNamedImports(named)
      && named.elements.length > 0 && named.elements.every(element => element.isTypeOnly);
    if (!onlyTypes && NETWORK_MODULES.has(module.replace(/^node:/, ''))) native.add('network-input');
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
      || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node) || ts.isTypeAssertionExpression(node))) node = node.expression;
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
  function constant(expr) {
    const decl = symbol(expr)?.valueDeclaration;
    return decl && ts.isVariableDeclaration(decl) && decl.getSourceFile() === tree
      && (decl.parent.flags & ts.NodeFlags.Const) && decl.end <= expr.getStart(tree) ? decl : null;
  }

  const primitive = shape => shape === 'string' || shape === 'scalar';

  // These values can be evaluated at collection without invoking user code. The evaluator only
  // needs their shapes: parameterized registration expands one task per finite, known row.
  function dataShape(node, parameters = new Map(), fuel = {left: EXPRESSION_BUDGET}, depth = EXPRESSION_DEPTH) {
    const expr = inner(node);
    if (!expr || depth <= 0 || fuel.left-- <= 0) return null;
    const shapeOf = child => dataShape(child, parameters, fuel, depth - 1);
    if (literal(expr) !== null) return 'string';
    if (ts.isNumericLiteral(expr) || ts.isBigIntLiteral(expr) || origin(expr, 'undefined')
      || [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(expr.kind)) return 'scalar';
    if (ts.isIdentifier(expr)) {
      if (parameters.has(symbol(expr))) return parameters.get(symbol(expr));
      const decl = constant(expr);
      const shape = decl && shapeOf(decl.initializer);
      // Only the direct table binding is checked for mutable aliases at every use.
      return primitive(shape) ? shape : null;
    }
    if (ts.isPrefixUnaryExpression(expr)
      && [ts.SyntaxKind.PlusToken, ts.SyntaxKind.MinusToken].includes(expr.operator)
      && ts.isNumericLiteral(inner(expr.operand))) return 'scalar';
    if (ts.isTemplateExpression(expr)) {
      return expr.templateSpans.every(span => primitive(shapeOf(span.expression)))
        ? 'string' : null;
    }
    if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const left = shapeOf(expr.left), right = shapeOf(expr.right);
      if (primitive(left) && primitive(right)) {
        return left === 'string' || right === 'string' ? 'string' : 'scalar';
      }
    }
    if (ts.isArrayLiteralExpression(expr)) {
      return expr.elements.every(element => shapeOf(element) !== null) ? 'array' : null;
    }
    if (ts.isObjectLiteralExpression(expr)) {
      const entries = expr.properties.every(entry => {
        if (ts.isSpreadAssignment(entry)) {
          const spread = inner(entry.expression);
          return ts.isObjectLiteralExpression(spread) && shapeOf(spread) === 'object';
        }
        return ts.isPropertyAssignment(entry)
          && (ts.isIdentifier(entry.name) || ts.isStringLiteral(entry.name) || ts.isNumericLiteral(entry.name))
          && entry.name.text !== '__proto__' && shapeOf(entry.initializer) !== null;
      });
      return entries ? 'object' : null;
    }
    return null;
  }

  function transparentUse(node) {
    let expr = node;
    while (expr.parent?.expression === expr && inner(expr.parent) === node && expr.parent !== node) expr = expr.parent;
    return expr;
  }

  function directCallee(node) {
    const expr = transparentUse(node);
    return ts.isCallExpression(expr.parent) && expr.parent.expression === expr && !expr.parent.questionDotToken;
  }

  function mapperShape(call, fuel = {left: EXPRESSION_BUDGET}) {
    if (!ts.isCallExpression(call) || call.questionDotToken || call.arguments.length !== 1) return null;
    const callback = inner(call.arguments[0]);
    if (!ts.isArrowFunction(callback) || callback.modifiers?.length || ts.isBlock(callback.body)
      || ![1, 2].includes(callback.parameters.length)
      || callback.parameters.some(param => !ts.isIdentifier(param.name) || param.initializer || param.dotDotDotToken)) return null;
    const symbols = callback.parameters.map(param => symbol(param.name));
    return symbols.every(Boolean) ? dataShape(callback.body, new Map(symbols.map(sym => [sym, 'parameter'])), fuel) : null;
  }

  let identifierUses;
  function references(id, declaration) {
    if (!identifierUses) {
      identifierUses = new Map();
      function gather(node) {
        if (ts.isIdentifier(node)) {
          const uses = identifierUses.get(node.text) ?? [];
          uses.push(node);
          identifierUses.set(node.text, uses);
        }
        ts.forEachChild(node, gather);
      }
      gather(tree);
    }
    const key = symbol(id);
    return (identifierUses.get(id.text) ?? []).filter(use => use !== declaration.name
      && (symbol(use) === key || ts.isShorthandPropertyAssignment(use.parent) && use.parent.name === use));
  }

  function writesTarget(expr) {
    const parent = expr.parent;
    return ts.isBinaryExpression(parent) && parent.left === expr
      && parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment
      && parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment
      || ts.isPrefixUnaryExpression(parent) && [ts.SyntaxKind.PlusPlusToken, ts.SyntaxKind.MinusMinusToken].includes(parent.operator)
      || ts.isPostfixUnaryExpression(parent) || ts.isDeleteExpression(parent)
      || (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) && parent.initializer === expr;
  }

  function assignmentPattern(expr) {
    const parent = expr.parent;
    return ts.isArrayLiteralExpression(parent) || ts.isObjectLiteralExpression(parent)
      || ts.isPropertyAssignment(parent) && parent.initializer === expr
      || ts.isShorthandPropertyAssignment(parent) && parent.name === expr
      || ts.isSpreadElement(parent) || ts.isSpreadAssignment(parent);
  }

  function writesBinding(node) {
    let expr = transparentUse(node);
    while (assignmentPattern(expr)) expr = transparentUse(expr.parent);
    return writesTarget(expr);
  }

  function propertyValue(value, access) {
    if (!value || access.questionDotToken) return null;
    const key = ts.isPropertyAccessExpression(access) ? undefined : inner(access.argumentExpression);
    if (ts.isArrayLiteralExpression(value) && key && ts.isNumericLiteral(key)) {
      return inner(value.elements[Number(key.text)]);
    }
    const name = property(access);
    if (name === null || !ts.isObjectLiteralExpression(value)) return null;
    let selected = null;
    for (const entry of value.properties) {
      if (!ts.isPropertyAssignment(entry) || !(ts.isIdentifier(entry.name) || ts.isStringLiteral(entry.name))) return null;
      if (entry.name.text === name) selected = inner(entry.initializer);
    }
    return selected;
  }

  function literalIndexRead(member, initial) {
    if (!ts.isElementAccessExpression(member) || member.questionDotToken
      || !ts.isNumericLiteral(inner(member.argumentExpression))) return false;
    let access = member;
    let value = initial;
    for (let depth = 0; depth < EXPRESSION_DEPTH; depth++) {
      value = propertyValue(value, access);
      if (!value) return false;
      const expr = transparentUse(access);
      const parent = expr.parent;
      if ((ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent))
        && parent.expression === expr) {
        access = parent;
      } else {
        return primitive(dataShape(value)) && !writesBinding(expr)
          && !(ts.isCallExpression(parent) && parent.expression === expr);
      }
    }
    return false;
  }

  function exportedBinding(id, declaration) {
    const stmt = ts.isVariableDeclaration(declaration) ? declaration.parent.parent : declaration;
    if (stmt.parent !== tree) return false;
    if (ts.getCombinedModifierFlags(stmt) & ts.ModifierFlags.Export) return true;
    return tree.statements.some(statement => {
      if (ts.isExportAssignment(statement)) {
        const expr = inner(statement.expression);
        return ts.isIdentifier(expr) && expr.text === id.text;
      }
      return ts.isExportDeclaration(statement) && !statement.isTypeOnly && !statement.moduleSpecifier
        && statement.exportClause && ts.isNamedExports(statement.exportClause)
        && statement.exportClause.elements.some(element => !element.isTypeOnly
          && (element.propertyName ?? element.name).text === id.text);
    });
  }

  function tableArgument(node) {
    const expr = transparentUse(node);
    const parent = expr.parent;
    if (!ts.isCallExpression(parent) || parent.questionDotToken || parent.arguments.length !== 1
      || parent.arguments[0] !== expr || !directCallee(parent)) return false;
    return !!registration(parent.expression, false)?.parameterizer;
  }

  function retainedTable(id, declaration) {
    if (exportedBinding(id, declaration)) return false;
    const initial = inner(declaration.initializer);
    if (!initial || !ts.isArrayLiteralExpression(initial)) return false;
    return references(id, declaration).every(use => {
      const expr = transparentUse(use);
      const parent = expr.parent;
      if (ts.isCallExpression(parent)) return tableArgument(expr);
      if (ts.isForOfStatement(parent) && parent.expression === expr) {
        return initial.elements.every(row => primitive(dataShape(row)));
      }
      if ((ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)) && parent.expression === expr) {
        const member = transparentUse(parent);
        if (ts.isPropertyAccessExpression(parent) && !parent.questionDotToken
          && parent.name.text === 'map' && ts.isCallExpression(member.parent)
          && member.parent.expression === member) {
          return mapperShape(member.parent) !== null && tableArgument(member.parent);
        }
        return literalIndexRead(parent, initial);
      }
      return false;
    });
  }

  function finiteRows(node, allowMap = true, primitiveOnly = false,
    fuel = {left: EXPRESSION_BUDGET}, depth = EXPRESSION_DEPTH) {
    const expr = inner(node);
    if (!expr || depth <= 0 || fuel.left-- <= 0) return false;
    if (ts.isArrayLiteralExpression(expr)) {
      return expr.elements.length > 0 && expr.elements.every(row => {
        const shape = dataShape(row, new Map(), fuel, depth - 1);
        return primitiveOnly ? primitive(shape) : shape !== null;
      });
    }
    if (ts.isIdentifier(expr)) {
      const decl = constant(expr);
      return !!decl && retainedTable(expr, decl) && finiteRows(decl.initializer, false, primitiveOnly, fuel, depth - 1);
    }
    if (!allowMap || !ts.isCallExpression(expr)) return false;
    const shape = mapperShape(expr, fuel);
    if (!shape || primitiveOnly && !primitive(shape)) return false;
    const member = inner(expr.expression);
    return (ts.isPropertyAccessExpression(member) || ts.isElementAccessExpression(member))
      && !member.questionDotToken && property(member) === 'map'
      && finiteRows(member.expression, false, false, fuel, depth - 1);
  }

  function suiteReceivesRows(factory, name) {
    if (name !== 'describe' && name !== 'suite') return false;
    const use = transparentUse(factory);
    const call = use.parent;
    if (!ts.isCallExpression(call) || call.expression !== use || call.arguments.length !== 2) return true;
    const callback = inner(call.arguments[1]);
    return !ts.isArrowFunction(callback) || callback.parameters.length > 0;
  }

  function registration(expr, validateRows = true) {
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
      const base = registration(expr.expression, validateRows);
      if (!base) return null;
      const name = property(expr);
      if (!base.parameterizer && !base.parameterized && PARAMETERIZERS.has(name)) return {...base, parameterizer: true};
      if (!base.parameterizer && STATIC_MODIFIERS.has(name)) return base;
      return {...base, reasons: [...base.reasons, MODIFIERS.get(name) ?? 'dynamic-test-registration']};
    }
    if (ts.isCallExpression(expr) || ts.isTaggedTemplateExpression(expr)) {
      const base = registration(ts.isCallExpression(expr) ? expr.expression : expr.tag, validateRows);
      if (validateRows && base && ts.isCallExpression(expr) && base.parameterizer && !expr.questionDotToken
        && expr.arguments.length === 1 && finiteRows(expr.arguments[0], true, suiteReceivesRows(expr, base.name))) {
        return {...base, parameterizer: false, parameterized: true};
      }
      if (base) return {...base, parameterizer: false, reasons: [...base.reasons, 'dynamic-test-registration']};
    }
    return null;
  }
  function closedArgument(argument, parameters) {
    const expr = inner(argument);
    if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) return true;
    if (ts.isIdentifier(expr)) {
      const decl = symbol(expr)?.valueDeclaration;
      if (decl?.getSourceFile() === tree && ts.isFunctionDeclaration(decl) && decl.body) return true;
      const value = inner(constant(expr)?.initializer);
      if (value && (ts.isArrowFunction(value) || ts.isFunctionExpression(value))) return true;
    }
    return dataShape(expr, parameters) !== null;
  }

  function registrationBody(body, parameters) {
    const statements = ts.isBlock(body) ? body.statements : [body];
    return statements.length > 0 && statements.every(statement => {
      if (ts.isVariableStatement(statement)) {
        return !!(statement.declarationList.flags & ts.NodeFlags.Const)
          && statement.declarationList.declarations.every(decl => ts.isIdentifier(decl.name)
            && dataShape(decl.initializer, parameters) !== null);
      }
      if (ts.isForOfStatement(statement)) {
        const loop = loopParameters(statement);
        return loop && registrationBody(statement.statement, new Map([...parameters, ...loop]));
      }
      const expr = inner(ts.isExpressionStatement(statement) ? statement.expression : statement);
      if (!ts.isCallExpression(expr) || expr.questionDotToken) return false;
      const found = registration(expr.expression);
      return !!found && !found.parameterizer && !found.reasons.includes('dynamic-test-registration')
        && expr.arguments.every(argument => closedArgument(argument, parameters));
    });
  }

  function loopBinding(loop) {
    const declaration = loop.initializer;
    if (loop.awaitModifier || !ts.isVariableDeclarationList(declaration)
      || !(declaration.flags & ts.NodeFlags.Const) || declaration.declarations.length !== 1) return null;
    const binding = declaration.declarations[0];
    return ts.isIdentifier(binding.name) ? binding.name : null;
  }

  function commonShape(shapes) {
    if (shapes.every(shape => shape === 'string')) return 'string';
    if (shapes.every(primitive)) return 'scalar';
    return 'parameter';
  }

  function loopParameters(loop) {
    const binding = loopBinding(loop);
    if (!binding || !finiteRows(loop.expression, false, true)) return null;
    let array = inner(loop.expression);
    if (ts.isIdentifier(array)) array = inner(constant(array).initializer);
    return new Map([[symbol(binding), commonShape(array.elements.map(row => dataShape(row)))]]);
  }

  function helperBindings(fn) {
    const outer = transparentUse(fn);
    const decl = ts.isFunctionDeclaration(fn) ? fn
      : ts.isArrowFunction(fn) && ts.isVariableDeclaration(outer.parent)
        && outer.parent.initializer === outer && (outer.parent.parent.flags & ts.NodeFlags.Const) ? outer.parent : null;
    if (!decl?.name || !ts.isIdentifier(decl.name) || !fn.body || fn.asteriskToken
      || ts.getCombinedModifierFlags(fn) & ts.ModifierFlags.Async
      || exportedBinding(decl.name, decl)
      || fn.parameters.some(param => !ts.isIdentifier(param.name) || param.initializer || param.dotDotDotToken)) return null;
    if (fn.parameters.some(param => references(param.name, param).some(writesBinding))) return null;
    const uses = references(decl.name, decl);
    if (!uses.length) return null;
    const shapes = [];
    for (const use of uses) {
      if (!directCallee(use) || ts.isVariableDeclaration(decl) && decl.end > use.getStart(tree)) return null;
      const call = transparentUse(use).parent;
      const parameters = registrationContext(call, false);
      if (!parameters || call.arguments.length !== fn.parameters.length) return null;
      const argumentsShapes = call.arguments.map(argument => dataShape(argument, parameters));
      if (argumentsShapes.some(shape => !shape || shape === 'parameter')) return null;
      shapes.push(argumentsShapes);
    }
    const bindings = new Map(fn.parameters.map((param, index) => [
      symbol(param.name), commonShape(shapes.map(call => call[index])),
    ]));
    return registrationBody(fn.body, bindings) ? bindings : null;
  }

  function registrationContext(node, allowHelper = true) {
    const parameters = new Map();
    const loops = [];
    const finish = () => loops.every(loop => registrationBody(loop.statement, parameters)) ? parameters : null;
    for (let current = node.parent; current && current !== tree; current = current.parent) {
      if (ts.isForOfStatement(current)) {
        const loop = loopParameters(current);
        if (!loop || node.getStart(tree) < current.statement.getStart(tree)) return null;
        for (const [binding, shape] of loop) parameters.set(binding, shape);
        loops.push(current);
      } else if (ts.isIfStatement(current) || ts.isConditionalExpression(current) || ts.isSwitchStatement(current)
        || ts.isIterationStatement(current, false) || ts.isTryStatement(current)) return null;
      if (ts.isBinaryExpression(current) && [ts.SyntaxKind.AmpersandAmpersandToken,
        ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(current.operatorToken.kind)) return null;
      if (ts.isFunctionLike(current)) {
        const callback = transparentUse(current);
        const parent = callback.parent;
        const enclosing = ts.isCallExpression(parent) && registration(parent.expression);
        if (!enclosing || !['describe', 'suite'].includes(enclosing.name)
          || enclosing.parameterizer || enclosing.reasons.length || !parent.arguments.includes(callback)) {
          const help = allowHelper && helperBindings(current);
          if (!help) return null;
          for (const [binding, shape] of help) parameters.set(binding, shape);
          return finish();
        }
      }
    }
    return finish();
  }
  function registrationUsedAsValue(node) {
    let expr = transparentUse(node);
    while ((ts.isPropertyAccessExpression(expr.parent) || ts.isElementAccessExpression(expr.parent))
      && expr.parent.expression === expr) expr = transparentUse(expr.parent);
    return !directCallee(expr);
  }
  function visit(node) {
    if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier && literal(node.moduleSpecifier) === 'vitest'
      && (!node.exportClause || ts.isNamespaceExport(node.exportClause)
        || node.exportClause.elements.some(elem => !elem.isTypeOnly && REGISTRATIONS.has((elem.propertyName ?? elem.name).text)))) {
      native.add('dynamic-test-registration');
    }
    if (ts.isExportDeclaration(node) && !node.isTypeOnly
      && NETWORK_MODULES.has(literal(node.moduleSpecifier)?.replace(/^node:/, ''))
      && (!node.exportClause || ts.isNamespaceExport(node.exportClause) || !node.exportClause.elements.length
        || node.exportClause.elements.some(element => !element.isTypeOnly))) native.add('network-input');
    if (ts.isImportEqualsDeclaration(node) && !node.isTypeOnly && ts.isExternalModuleReference(node.moduleReference)
      && NETWORK_MODULES.has(literal(node.moduleReference.expression)?.replace(/^node:/, ''))) native.add('network-input');
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = inner(node.expression);
      const known = binding(callee);
      const base = known?.module.replace(/^node:/, '');
      if (NETWORK_MODULES.has(base)) native.add('network-input');
      if (ts.isIdentifier(callee) && !local(callee) && NETWORK_GLOBALS.has(callee.text)) {
        networkGlobals.add(callee.text);
      } else if ((ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee))
        && ts.isIdentifier(callee.expression) && !local(callee.expression)
        && ['globalThis', 'window', 'self', 'global'].includes(callee.expression.text)) {
        const name = property(callee);
        if (NETWORK_GLOBALS.has(name)) networkGlobals.add(name);
      }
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
          if (registered.parameterizer) {
            if (!directCallee(node) || node.questionDotToken || node.arguments.length !== 1
              || !finiteRows(node.arguments[0])) native.add('dynamic-test-registration');
          } else if (!registered.reasons.length) {
            const context = registrationContext(node);
            if (!context || dataShape(node.arguments[0], context) !== 'string' || node.questionDotToken) {
              native.add('dynamic-test-registration');
            }
          }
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
    if (ts.isIdentifier(node) && !ts.isImportSpecifier(node.parent)) {
      const imported = declarations.get(symbol(node));
      if (imported?.module === 'vitest' && REGISTRATIONS.has(imported.member) && registrationUsedAsValue(node)) {
        native.add('dynamic-test-registration');
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  if (runner === 'playwright') native.add('playwright');

  return {
    runner, native_reasons: [...native].sort(), network_globals: [...networkGlobals].sort(),
    source_inputs: [...sourceInputs].sort(),
    cwd_inputs: [...cwdInputs].sort(), opaque_inputs: [...opaque].sort(), config_runner: null,
    config_options: null,
  };
}
