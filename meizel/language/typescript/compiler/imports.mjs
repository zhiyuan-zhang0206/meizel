// Import syntax comes from the compiler; policy resolution never promotes untracked files to facts.
// See meizel/docs/checker/typescript.md.
export function imports(ts, context, tree, result, dependencies) {
  const bindings = new Map();
  const line = node => tree.getLineAndCharacterOfPosition(node.getStart(tree)).line + 1;
  const record = (literal, node, names, kind = 'import') => {
    if (!literal || !ts.isStringLiteralLike(literal)) return undefined;
    const spec = literal.text;
    if (dependencies) {
      dependencies.specifiers.add(spec);
      return {target: spec, firstParty: false, spec};
    }
    const module = context.resolve(spec, tree.fileName);
    const dst = module && context.relative(module.resolvedFileName);
    if (dst && context.tracked.has(dst)) {
      if (dst !== result.path) result.facts.push([dst, line(node), kind, names, `${kind} from ${JSON.stringify(spec)}`]);
      return {target: dst, firstParty: true, spec};
    }
    if (context.localSpecifier(spec, tree.fileName)) {
      result.problems.push([line(node), 'unresolved-import', `cannot resolve first-party TypeScript import ${JSON.stringify(spec)}`]);
      return {target: spec, firstParty: false, unresolved: true, spec};
    }
    result.external.push(spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0]);
    return {target: spec, firstParty: false, spec};
  };
  function bind(identifier, origin, member) {
    const symbol = context.checker.getSymbolAtLocation(identifier);
    if (symbol) bindings.set(symbol, {...origin, member});
  }
  function requireCall(node) {
    if (!ts.isIdentifier(node.expression) || node.expression.text !== 'require') return false;
    const symbol = context.checker.getSymbolAtLocation(node.expression);
    return !symbol?.declarations?.some(declaration => !declaration.getSourceFile().isDeclarationFile);
  }
  function visit(node) {
    if (ts.isImportDeclaration(node)) {
      const clause = node.importClause;
      const named = clause?.namedBindings;
      const names = named && ts.isNamedImports(named) ? named.elements.map(element => (element.propertyName ?? element.name).text) : [];
      const origin = record(node.moduleSpecifier, node, names);
      if (origin && clause) {
        if (clause.name) bind(clause.name, origin, 'default');
        if (named && ts.isNamespaceImport(named)) bind(named.name, origin, '');
        if (named && ts.isNamedImports(named)) for (const element of named.elements) bind(element.name, origin, (element.propertyName ?? element.name).text);
      }
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier) {
      const names = node.exportClause && ts.isNamedExports(node.exportClause) ? node.exportClause.elements.map(element => (element.propertyName ?? element.name).text) : [];
      record(node.moduleSpecifier, node, names);
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      const origin = record(node.moduleReference.expression, node, []);
      if (origin) bind(node.name, origin, '');
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      record(node.argument.literal, node, []);
    } else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || requireCall(node))) {
      if (node.arguments[0] && ts.isStringLiteralLike(node.arguments[0])) {
        const parent = ts.isAwaitExpression(node.parent) ? node.parent.parent : node.parent;
        const declaration = (requireCall(node) || ts.isAwaitExpression(node.parent)) && ts.isVariableDeclaration(parent) ? parent : undefined;
        const named = declaration && ts.isObjectBindingPattern(declaration.name) ? declaration.name.elements : [];
        const names = named.filter(element => !element.dotDotDotToken).map(element => (element.propertyName ?? element.name).getText(tree));
        const origin = record(node.arguments[0], node, names);
        if (origin && declaration) {
          if (ts.isIdentifier(declaration.name)) bind(declaration.name, origin, '');
          for (const element of named) if (ts.isIdentifier(element.name)) bind(element.name, origin, element.dotDotDotToken ? '' : (element.propertyName ?? element.name).getText(tree));
        }
      }
      else if (dependencies) dependencies.dynamic = true;
      else result.restricted.push([line(node), requireCall(node) ? 'require()' : 'import()', 'computed target']);
    }
    if (dependencies && ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const {expression: receiver, name} = node.expression;
      if (ts.isIdentifier(receiver)) {
        const binding = bindings.get(context.checker.getSymbolAtLocation(receiver));
        const vitest = binding?.spec === 'vitest' && ['vi', 'vitest'].includes(binding.member);
        const global = !context.checker.getSymbolAtLocation(receiver)?.declarations?.length &&
          ['vi', 'vitest'].includes(receiver.text);
        if ((vitest || global) && ['mock', 'doMock', 'unmock', 'doUnmock', 'importActual', 'importMock'].includes(name.text)) {
          const arg = node.arguments[0];
          if (!arg || (!ts.isStringLiteralLike(arg) &&
            !(ts.isCallExpression(arg) && arg.expression.kind === ts.SyntaxKind.ImportKeyword))) dependencies.dynamic = true;
          else if (ts.isStringLiteralLike(arg)) record(arg, node, []);
        }
      }
      if (ts.isMetaProperty(receiver) && receiver.keywordToken === ts.SyntaxKind.ImportKeyword &&
        ['glob', 'globEager'].includes(name.text)) dependencies.dynamic = true;
    }
    if (dependencies && ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'URL') {
      const base = node.arguments?.[1];
      const url = base && ts.isPropertyAccessExpression(base) && base.name.text === 'url' &&
        ts.isMetaProperty(base.expression) && base.expression.keywordToken === ts.SyntaxKind.ImportKeyword;
      const local = context.checker.getSymbolAtLocation(node.expression)?.declarations
        ?.some(declaration => !declaration.getSourceFile().isDeclarationFile);
      if (url && !local) {
        const arg = node.arguments?.[0];
        if (!arg || !ts.isStringLiteralLike(arg)) dependencies.dynamic = true;
        else if (!/^[a-z][a-z0-9+.-]*:/i.test(arg.text) && !arg.text.startsWith('//')) {
          dependencies.specifiers.add(arg.text.startsWith('.') || arg.text.startsWith('/') ? arg.text : './' + arg.text);
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  if (dependencies) {
    for (const node of tree.statements) if (ts.isImportDeclaration(node)) visit(node);
    for (const node of tree.statements) if (!ts.isImportDeclaration(node)) visit(node);
  } else visit(tree);
  return {bindings, record};
}
