//! Closed, non-executing extraction of configuration expressions. Object entries retain
//! JavaScript order until local config spreads and Vite alias precedence have been resolved.

use super::*;
use oxc_syntax::operator::BinaryOperator;
use std::cell::Cell;

const TRANSFORM_PLUGINS: &[&str] = &[
    "@vitejs/plugin-react",
    "vite-plugin-svgr",
    "@tailwindcss/vite",
];
const SERVER_HOOKS: &[&str] = &["configureServer", "configurePreviewServer"];

pub(super) fn extract<'a>(
    scanner: &Scanner<'a, '_>,
    program: &'a Program<'a>,
    facts: &mut SourceTestFacts,
) {
    let Some(exported) = program.body.iter().find_map(|stmt| match stmt {
        Statement::ExportDefaultDeclaration(export) => export.declaration.as_expression(),
        _ => None,
    }) else {
        return;
    };
    let mut expression = exported.get_inner_expression();
    if let Expression::CallExpression(call) = expression {
        facts.config_runner = scanner.binding(&call.callee).and_then(|(module, name)| {
            (name == "defineConfig")
                .then(|| config_runner(module))
                .flatten()
        });
        if facts.config_runner.is_none() || call.arguments.len() != 1 {
            return;
        }
        let Some(arg) = call.arguments[0].as_expression() else {
            return;
        };
        expression = arg.get_inner_expression();
    }
    if !matches!(
        expression,
        Expression::ObjectExpression(_) | Expression::Identifier(_)
    ) && facts.config_runner.is_none()
    {
        return;
    }
    let fuel = Cell::new(32_768);
    let evaluator = Evaluator {
        scanner,
        parameters: BTreeMap::new(),
        fuel: &fuel,
    };
    let mut imports = BTreeSet::new();
    let mut runtime_safe = true;
    let mut structure_safe = true;
    for stmt in &program.body {
        match stmt {
            Statement::ImportDeclaration(import) if !import.import_kind.is_type() => {
                if import.specifiers.as_ref().is_some_and(|specifiers| {
                    !specifiers.is_empty()
                        && specifiers.iter().all(|binding| matches!(
                            binding, ImportDeclarationSpecifier::ImportSpecifier(spec) if spec.import_kind.is_type()
                        ))
                }) {
                    continue;
                }
                let module = import.source.value.as_str();
                if is_relative(module) {
                    imports.insert(module.to_owned());
                } else if import.specifiers.is_none() {
                    structure_safe = false;
                } else if config_runner(module).is_none()
                    && !TRANSFORM_PLUGINS.contains(&module)
                    && !matches!(
                        module,
                        "node:path" | "path" | "node:url" | "url" | "node:fs" | "fs"
                    )
                {
                    runtime_safe = false;
                }
            }
            Statement::VariableDeclaration(decl) => {
                structure_safe &= decl.kind == VariableDeclarationKind::Const
                    && decl.declarations.iter().all(|item| {
                        item.id.get_binding_identifier().is_some() && item.init.is_some()
                    });
                runtime_safe &= decl.declarations.iter().all(|item| {
                    item.init
                        .as_ref()
                        .is_some_and(|value| evaluator.inert(value, 24))
                });
            }
            Statement::ImportDeclaration(_)
            | Statement::ExportDefaultDeclaration(_)
            | Statement::TSInterfaceDeclaration(_)
            | Statement::TSTypeAliasDeclaration(_)
            | Statement::EmptyStatement(_) => {}
            _ => structure_safe = false,
        }
    }
    facts.config_imports = imports.into_iter().collect();
    if !structure_safe {
        return;
    }
    facts.config_runtime_safe = runtime_safe && evaluator.inert(exported, 48);
    let value = evaluator.value(expression, 48);
    if value.get("$object").is_some() || value.get("$import").is_some() {
        facts.config_options = Some(value);
    }
}

fn is_relative(spec: &str) -> bool {
    spec.starts_with("./") || spec.starts_with("../")
}

fn property<'b>(entry: &'b ObjectProperty<'_>) -> Option<&'b str> {
    if entry.computed || entry.kind != PropertyKind::Init {
        return None;
    }
    let name = match &entry.key {
        PropertyKey::StaticIdentifier(name) => name.name.as_str(),
        PropertyKey::StringLiteral(text) => text.value.as_str(),
        _ => return None,
    };
    (!name.starts_with('$') && name != "__proto__").then_some(name)
}

fn arrow_result<'a, 'b>(arrow: &'b ArrowFunctionExpression<'a>) -> Option<&'b Expression<'a>> {
    if arrow.r#async || !arrow.expression {
        return None;
    }
    match arrow.body.statements.as_slice() {
        [Statement::ExpressionStatement(stmt)] => Some(&stmt.expression),
        _ => None,
    }
}

struct Evaluator<'a, 's, 'e> {
    scanner: &'e Scanner<'a, 's>,
    parameters: BTreeMap<SymbolId, Value>,
    fuel: &'e Cell<usize>,
}

impl<'a> Evaluator<'a, '_, '_> {
    fn consume(&self) -> bool {
        let Some(remaining) = self.fuel.get().checked_sub(1) else {
            return false;
        };
        self.fuel.set(remaining);
        true
    }

    fn constant(&self, id: &IdentifierReference<'_>) -> Option<&Expression<'a>> {
        let symbol = self.scanner.symbol(id)?;
        let AstKind::VariableDeclarator(decl) =
            self.scanner.semantic.symbol_declaration(symbol).kind()
        else {
            return None;
        };
        if decl.kind != VariableDeclarationKind::Const || decl.id.get_binding_identifier().is_none()
        {
            return None;
        }
        decl.init.as_ref()
    }

    fn bound_call(&self, call: &CallExpression<'a>, module: &str, name: &str) -> bool {
        self.scanner
            .binding(&call.callee)
            .is_some_and(|(bound, member)| {
                bound.strip_prefix("node:").unwrap_or(bound) == module && member == name
            })
    }

    fn global_call(&self, call: &CallExpression<'a>, object: &str, method: &str) -> bool {
        member(call.callee.get_inner_expression()).is_some_and(|(target, name)| {
            name == Some(method) && self.scanner.global(target, object)
        })
    }

    fn value(&self, expr: &Expression<'a>, depth: u8) -> Value {
        if depth == 0 || !self.consume() {
            return Value::Null;
        }
        let expr = expr.get_inner_expression();
        let depth = depth - 1;
        if let Some(value) = literal(expr) {
            return json!(value);
        }
        if import_meta(expr, "dirname") || self.scanner.global(expr, "__dirname") {
            return json!({"$configPath": "."});
        }
        if self.scanner.binding(expr).is_some_and(|(module, name)| {
            module == "vitest/config" && name == "configDefaults.exclude"
        }) {
            return json!(VITEST_EXCLUDES);
        }
        match expr {
            Expression::Identifier(id) => {
                if let Some(value) = self
                    .scanner
                    .symbol(id)
                    .and_then(|id| self.parameters.get(&id))
                {
                    return value.clone();
                }
                if let Some(init) = self.constant(id) {
                    return self.value(init, depth);
                }
                if let Some((module, name)) = self.scanner.binding(expr)
                    && is_relative(module)
                {
                    return json!({"$import": [module, name]});
                }
                Value::Null
            }
            Expression::StaticMemberExpression(_) | Expression::ComputedMemberExpression(_) => {
                let Some((base, Some(name))) = member(expr) else {
                    return Value::Null;
                };
                let mut parts = self.value(base, depth);
                if parts.get("$import").is_some() {
                    let mut members = parts
                        .get("$members")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    members.push(json!(name));
                    parts["$members"] = json!(members);
                    return parts;
                }
                parts
                    .get("$object")
                    .and_then(Value::as_array)
                    .and_then(|entries| {
                        entries.iter().rev().find_map(|entry| {
                            let [key, value] = entry.as_array()?.as_slice() else {
                                return None;
                            };
                            if key.is_null() {
                                return Some(Value::Null);
                            }
                            (key.as_str() == Some(name)).then(|| value.clone())
                        })
                    })
                    .unwrap_or(Value::Null)
            }
            Expression::NullLiteral(_) => json!({"$null": true}),
            Expression::BooleanLiteral(value) => json!(value.value),
            Expression::NumericLiteral(value) => json!(value.value),
            Expression::RegExpLiteral(regex) => {
                json!({"$regex": [regex.regex.pattern.text.as_str(), regex.regex.flags.to_string()]})
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let left = self.value(&binary.left, depth);
                let right = self.value(&binary.right, depth);
                match (left.as_str(), right.as_str()) {
                    (Some(left), Some(right)) => json!(format!("{left}{right}")),
                    _ => Value::Null,
                }
            }
            Expression::TemplateLiteral(template) => {
                let mut text = String::new();
                for (index, quasi) in template.quasis.iter().enumerate() {
                    let Some(cooked) = quasi.value.cooked else {
                        return Value::Null;
                    };
                    text.push_str(cooked.as_str());
                    if let Some(expr) = template.expressions.get(index) {
                        let value = self.value(expr, depth);
                        let Some(value) = value.as_str() else {
                            return Value::Null;
                        };
                        text.push_str(value);
                    }
                }
                json!(text)
            }
            Expression::ObjectExpression(object) => {
                let mut fields = Vec::new();
                for entry in &object.properties {
                    match entry {
                        ObjectPropertyKind::ObjectProperty(entry) if !entry.method => {
                            let Some(key) = property(entry) else {
                                return Value::Null;
                            };
                            let value = if key == "plugins" {
                                self.plugins(&entry.value, depth)
                            } else {
                                self.value(&entry.value, depth)
                            };
                            fields.push(json!([key, value]));
                        }
                        ObjectPropertyKind::SpreadProperty(spread) => {
                            fields.push(json!([Value::Null, self.value(&spread.argument, depth)]));
                        }
                        _ => return Value::Null,
                    }
                }
                json!({"$object": fields})
            }
            Expression::ArrayExpression(array) => {
                let mut result = Vec::new();
                for entry in &array.elements {
                    if let ArrayExpressionElement::SpreadElement(spread) = entry {
                        let Value::Array(values) = self.value(&spread.argument, depth) else {
                            return Value::Null;
                        };
                        result.extend(values);
                    } else {
                        result.push(
                            entry
                                .as_expression()
                                .map_or(Value::Null, |value| self.value(value, depth)),
                        );
                    }
                }
                Value::Array(result)
            }
            Expression::CallExpression(call) => self.call(call, depth).unwrap_or(Value::Null),
            _ => Value::Null,
        }
    }

    fn call(&self, call: &CallExpression<'a>, depth: u8) -> Option<Value> {
        let args: Vec<_> = call
            .arguments
            .iter()
            .map(Argument::as_expression)
            .collect::<Option<_>>()?;
        if self.bound_call(call, "url", "fileURLToPath")
            && let [arg] = args.as_slice()
        {
            if import_meta(arg, "url") {
                return Some(json!({"$configFile": true}));
            }
            let Expression::NewExpression(new) = arg.get_inner_expression() else {
                return None;
            };
            if !self.scanner.global(&new.callee, "URL")
                || new.arguments.len() != 2
                || !import_meta(new.arguments[1].as_expression()?, "url")
            {
                return None;
            }
            let target = self.value(new.arguments[0].as_expression()?, depth);
            let target = target.as_str()?;
            return (is_relative(target) && !target.contains(['%', '?', '#', ':', '\\']))
                .then(|| json!({"$configPath": target}));
        }
        if self.bound_call(call, "path", "dirname")
            && let [arg] = args.as_slice()
        {
            let raw = self.value(arg, depth);
            if raw.get("$configFile").is_some() {
                return Some(json!({"$configPath": "."}));
            }
            let dirname = |text: &str| {
                text.trim_end_matches('/')
                    .rsplit_once('/')
                    .map_or_else(|| ".".to_owned(), |(parent, _)| parent.to_owned())
            };
            for anchor in ["$configPath", "$cwdPath"] {
                if let Some(path) = raw.get(anchor).and_then(Value::as_str) {
                    return Some(json!({anchor: dirname(path)}));
                }
            }
            return raw.as_str().map(|path| json!(dirname(path)));
        }
        let join = self.bound_call(call, "path", "join");
        if join || self.bound_call(call, "path", "resolve") {
            let (first, tail) = args.split_first()?;
            let raw = self.value(first, depth);
            let (anchor, first) = if let Some(path) = raw.get("$configPath").and_then(Value::as_str)
            {
                (Some("$configPath"), path)
            } else if let Some(path) = raw.get("$cwdPath").and_then(Value::as_str) {
                (Some("$cwdPath"), path)
            } else {
                ((!join).then_some("$cwdPath"), raw.as_str()?)
            };
            let mut path = first.to_owned();
            for arg in tail {
                let next = self.value(arg, depth);
                let next = next.as_str()?;
                if next.starts_with('/') {
                    return None;
                }
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(next);
            }
            return if let Some(anchor) = anchor {
                Some(json!({anchor: path}))
            } else {
                Some(json!(path))
            };
        }
        if self.global_call(call, "process", "cwd") && args.is_empty() {
            return Some(json!({"$cwdPath": "."}));
        }
        if self.global_call(call, "JSON", "stringify")
            && let [arg] = args.as_slice()
        {
            let value = self.value(arg, depth);
            if value.is_boolean() || value.is_number() || value.is_string() {
                return Some(json!(value.to_string()));
            }
            if value.get("$null").is_some() {
                return Some(json!("null"));
            }
        }
        if self.global_call(call, "Object", "fromEntries")
            && let [arg] = args.as_slice()
        {
            let Expression::CallExpression(map) = arg.get_inner_expression() else {
                return None;
            };
            let (entries, Some("map")) = member(map.callee.get_inner_expression())? else {
                return None;
            };
            let [mapper] = map.arguments.as_slice() else {
                return None;
            };
            let Expression::ArrowFunctionExpression(mapper) =
                mapper.as_expression()?.get_inner_expression()
            else {
                return None;
            };
            let [parameter] = mapper.params.items.as_slice() else {
                return None;
            };
            if mapper.params.rest.is_some() {
                return None;
            }
            let symbol = parameter
                .pattern
                .get_binding_identifier()?
                .symbol_id
                .get()?;
            let expression = arrow_result(mapper)?;
            let Value::Array(entries) = self.value(entries, depth) else {
                return None;
            };
            if entries.len() > 512 {
                return None;
            }
            let mut fields = Vec::with_capacity(entries.len());
            for entry in entries {
                entry.as_str()?;
                let mut parameters = self.parameters.clone();
                parameters.insert(symbol, entry);
                let nested = Evaluator {
                    scanner: self.scanner,
                    parameters,
                    fuel: self.fuel,
                };
                let Value::Array(pair) = nested.value(expression, depth) else {
                    return None;
                };
                let [name, _] = pair.as_slice() else {
                    return None;
                };
                let name = name.as_str()?;
                if name.starts_with('$') || name == "__proto__" {
                    return None;
                }
                fields.push(Value::Array(pair));
            }
            return Some(json!({"$object": fields}));
        }
        None
    }

    fn plugins(&self, value: &Expression<'a>, depth: u8) -> Value {
        let Expression::ArrayExpression(array) = value.get_inner_expression() else {
            return Value::Null;
        };
        Value::Array(
            array
                .elements
                .iter()
                .map(|entry| {
                    let Some(value) = entry.as_expression() else {
                        return Value::Null;
                    };
                    match value.get_inner_expression() {
                        Expression::BooleanLiteral(value) if !value.value => json!(false),
                        Expression::NullLiteral(_) => json!({"$null": true}),
                        Expression::CallExpression(call) => {
                            let Some((module, binding)) = self.scanner.binding(&call.callee) else {
                                return Value::Null;
                            };
                            if binding != "default"
                                || !TRANSFORM_PLUGINS.contains(&module)
                                || call.arguments.len() > 1
                            {
                                return Value::Null;
                            }
                            let args = call
                                .arguments
                                .iter()
                                .map(|arg| {
                                    arg.as_expression()
                                        .map_or(Value::Null, |expr| self.value(expr, depth))
                                })
                                .collect::<Vec<_>>();
                            json!({"$plugin": [module, args]})
                        }
                        Expression::ObjectExpression(object) if self.non_runtime_plugin(object) => {
                            json!({"$plugin": ["build-dev-html", []]})
                        }
                        _ => Value::Null,
                    }
                })
                .collect(),
        )
    }

    fn non_runtime_plugin(&self, plugin: &ObjectExpression<'a>) -> bool {
        let mut hooks = BTreeSet::new();
        let mut apply = None;
        let mut named = false;
        for field in &plugin.properties {
            let ObjectPropertyKind::ObjectProperty(field) = field else {
                return false;
            };
            let Some(key) = property(field) else {
                return false;
            };
            if !hooks.insert(key) {
                return false;
            }
            match key {
                "name"
                    if literal(field.value.get_inner_expression())
                        .is_some_and(|name| !name.is_empty()) =>
                {
                    named = true
                }
                "apply" => {
                    apply = self.plugin_command(&field.value);
                    if apply.is_none() {
                        return false;
                    }
                }
                "enforce"
                    if matches!(
                        literal(field.value.get_inner_expression()),
                        Some("pre" | "post")
                    ) => {}
                "transformIndexHtml" | "writeBundle" | "generateBundle" | "closeBundle"
                    if matches!(
                        field.value.get_inner_expression(),
                        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
                    ) => {}
                hook if SERVER_HOOKS.contains(&hook) && self.middleware_hook(&field.value) => {}
                _ => return false,
            }
        }
        named
            && (!hooks.iter().any(|key| SERVER_HOOKS.contains(key)) || apply == Some("serve"))
            && hooks
                .iter()
                .any(|key| !matches!(*key, "name" | "apply" | "enforce"))
            && (!hooks
                .iter()
                .any(|name| matches!(*name, "writeBundle" | "generateBundle" | "closeBundle"))
                || apply == Some("build"))
    }

    fn plugin_command(&self, value: &Expression<'a>) -> Option<&'static str> {
        let value = value.get_inner_expression();
        let command = if let Some(command) = literal(value) {
            command
        } else {
            let Expression::ArrowFunctionExpression(arrow) = value else {
                return None;
            };
            let [_, env] = arrow.params.items.as_slice() else {
                return None;
            };
            let env = env.pattern.get_binding_identifier()?.symbol_id.get()?;
            let Expression::BinaryExpression(test) = arrow_result(arrow)?.get_inner_expression()
            else {
                return None;
            };
            if test.operator != BinaryOperator::StrictEquality {
                return None;
            }
            let (object, Some("command")) = member(test.left.get_inner_expression())? else {
                return None;
            };
            let Expression::Identifier(id) = object.get_inner_expression() else {
                return None;
            };
            if self.scanner.symbol(id) != Some(env) {
                return None;
            }
            literal(test.right.get_inner_expression())?
        };
        match command {
            "serve" => Some("serve"),
            "build" => Some("build"),
            _ => None,
        }
    }

    fn middleware_hook(&self, value: &Expression<'a>) -> bool {
        let (params, body) = match value.get_inner_expression() {
            Expression::FunctionExpression(function) => {
                (&function.params, function.body.as_deref())
            }
            Expression::ArrowFunctionExpression(arrow) if !arrow.expression => {
                (&arrow.params, Some(arrow.body.as_ref()))
            }
            _ => return false,
        };
        let [server] = params.items.as_slice() else {
            return false;
        };
        let Some(server) = server
            .pattern
            .get_binding_identifier()
            .and_then(|id| id.symbol_id.get())
        else {
            return false;
        };
        let Some(body) = body else { return false };
        body.statements.iter().all(|stmt| match stmt {
            Statement::VariableDeclaration(decl) if decl.kind == VariableDeclarationKind::Const => {
                decl.declarations.iter().all(|decl| decl.init.as_ref().is_some_and(|value| self.inert(value, 24)))
            }
            Statement::ExpressionStatement(stmt) => {
                let Expression::CallExpression(call) = stmt.expression.get_inner_expression() else { return false };
                let Some((middleware, Some("use"))) = member(call.callee.get_inner_expression()) else { return false };
                let Some((object, Some("middlewares"))) = member(middleware.get_inner_expression()) else { return false };
                let callback = match call.arguments.as_slice() {
                    [callback] => callback.as_expression(),
                    [route, callback] if route.as_expression().and_then(literal).is_some() => callback.as_expression(),
                    _ => None,
                };
                !call.optional
                    && matches!(object.get_inner_expression(), Expression::Identifier(id) if self.scanner.symbol(id) == Some(server))
                    && callback.is_some_and(|callback| matches!(callback.get_inner_expression(),
                        Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)))
            }
            _ => false,
        })
    }

    // Initializers of config-local constants may read environment values for server/build
    // fields, but cannot invoke an arbitrary helper or mutate anything before export.
    fn inert(&self, expression: &Expression<'a>, depth: u8) -> bool {
        if depth == 0 || !self.consume() {
            return false;
        }
        let depth = depth - 1;
        let expression = expression.get_inner_expression();
        match expression {
            Expression::Identifier(_)
            | Expression::MetaProperty(_)
            | Expression::StringLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::RegExpLiteral(_) => true,
            Expression::TemplateLiteral(template) => template
                .expressions
                .iter()
                .all(|expr| self.inert(expr, depth)),
            Expression::BinaryExpression(binary) => {
                self.inert(&binary.left, depth) && self.inert(&binary.right, depth)
            }
            Expression::LogicalExpression(binary) => {
                self.inert(&binary.left, depth) && self.inert(&binary.right, depth)
            }
            Expression::ConditionalExpression(expr) => {
                [&expr.test, &expr.consequent, &expr.alternate]
                    .iter()
                    .all(|expr| self.inert(expr, depth))
            }
            Expression::StaticMemberExpression(member) => self.inert(&member.object, depth),
            Expression::ComputedMemberExpression(member) => {
                self.inert(&member.object, depth) && self.inert(&member.expression, depth)
            }
            Expression::ArrayExpression(array) => array.elements.iter().all(|entry| match entry {
                ArrayExpressionElement::SpreadElement(spread) => {
                    self.inert(&spread.argument, depth)
                }
                _ => entry
                    .as_expression()
                    .is_some_and(|expr| self.inert(expr, depth)),
            }),
            Expression::ObjectExpression(object) => {
                object.properties.iter().all(|entry| match entry {
                    ObjectPropertyKind::ObjectProperty(entry) => {
                        property(entry).is_some() && self.inert(&entry.value, depth)
                    }
                    ObjectPropertyKind::SpreadProperty(spread) => {
                        self.inert(&spread.argument, depth)
                    }
                })
            }
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::NewExpression(call) => {
                self.scanner.global(&call.callee, "URL")
                    && matches!(call.arguments.as_slice(), [target, base]
                    if target.as_expression().is_some_and(|expr| self.inert(expr, depth))
                        && base.as_expression().is_some_and(|expr| import_meta(expr, "url")))
            }
            Expression::CallExpression(call) => self.inert_call(call, depth),
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => self.inert_call(call, depth),
                _ => false,
            },
            _ => false,
        }
    }

    fn inert_call(&self, call: &CallExpression<'a>, depth: u8) -> bool {
        if self.call(call, depth).is_some() {
            return true;
        }
        let callee = call.callee.get_inner_expression();
        let bound_helper = self.scanner.binding(callee).is_some_and(|(module, name)| {
            name == "defineConfig" && config_runner(module).is_some()
                || name == "default" && TRANSFORM_PLUGINS.contains(&module)
        });
        let allowed = bound_helper || self.bound_call(call, "path", "resolve")
            || self.bound_call(call, "path", "join")
            || self.bound_call(call, "path", "dirname")
            || self.global_call(call, "Array", "from")
            || self.global_call(call, "Object", "entries")
            || self.scanner.global(callee, "String")
            || member(callee).is_some_and(|(base, method)| {
                let base = base.get_inner_expression();
                match method {
                    Some("map" | "flatMap") => match base {
                        Expression::ArrayExpression(_) => self.inert(base, depth),
                        Expression::CallExpression(array) => {
                            (self.global_call(array, "Object", "entries") || self.global_call(array, "Array", "from"))
                                && self.inert(base, depth)
                        }
                        _ => false,
                    },
                    Some("trim") => literal(base).is_some() || member(base).is_some_and(|(environment, _)| {
                        member(environment.get_inner_expression()).is_some_and(|(process, property)| {
                            property == Some("env") && self.scanner.global(process, "process")
                        })
                    }),
                    Some("padStart") => literal(base).is_some() || matches!(base,
                        Expression::CallExpression(call) if self.scanner.global(call.callee.get_inner_expression(), "String")
                            && self.inert(base, depth)),
                    _ => false,
                }
            });
        let callback = if self.global_call(call, "Array", "from") {
            Some(1)
        } else if member(callee)
            .is_some_and(|(_, method)| matches!(method, Some("map" | "flatMap")))
        {
            Some(0)
        } else {
            None
        };
        allowed
            && callback.is_none_or(|index| {
                call.arguments.get(index).and_then(Argument::as_expression).is_some_and(|expr| {
                    matches!(expr.get_inner_expression(), Expression::ArrowFunctionExpression(arrow)
                        if arrow_result(arrow).is_some_and(|expr| self.inert(expr, depth)))
                })
            })
            && call.arguments.iter().all(|arg| {
                arg.as_expression()
                    .is_some_and(|expr| self.inert(expr, depth))
            })
    }
}
