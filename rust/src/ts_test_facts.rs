use super::literal;
use oxc_ast::{AstKind, ast::*};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};
use oxc_syntax::node::NodeId;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Map, Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const VITEST_EXCLUDES: [&str; 2] = ["**/node_modules/**", "**/.git/**"];

// The decoder interns validated names as static labels.
type RunnerName = &'static str;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SourceTestFacts {
    #[serde(default, deserialize_with = "read_runner")]
    pub runner: Option<RunnerName>,
    #[serde(deserialize_with = "read_reasons")]
    pub native_reasons: Vec<&'static str>,
    pub source_inputs: Vec<String>,
    pub cwd_inputs: Vec<String>,
    #[serde(deserialize_with = "read_reasons")]
    pub opaque_inputs: Vec<&'static str>,
    #[serde(default, deserialize_with = "read_runner")]
    pub config_runner: Option<RunnerName>,
    pub config_options: Option<Map<String, Value>>,
}

fn read_runner<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<&'static str>, D::Error> {
    Option::<String>::deserialize(decoder)?
        .map(|runner| match runner.as_str() {
            "playwright" => Ok("playwright"),
            "vite" => Ok("vite"),
            "vitest" => Ok("vitest"),
            _ => Err(de::Error::custom("unknown cached TypeScript runner")),
        })
        .transpose()
}

fn read_reasons<'de, D: Deserializer<'de>>(decoder: D) -> Result<Vec<&'static str>, D::Error> {
    Vec::<String>::deserialize(decoder)?
        .into_iter()
        .map(|code| match code.as_str() {
            "dynamic-test-registration" => Ok("dynamic-test-registration"),
            "environment-input" => Ok("environment-input"),
            "network-input" => Ok("network-input"),
            "playwright" => Ok("playwright"),
            "process-input" => Ok("process-input"),
            "test-only" => Ok("test-only"),
            "test-skip" => Ok("test-skip"),
            "test-todo" => Ok("test-todo"),
            "typescript-unanchored-read" => Ok("typescript-unanchored-read"),
            "typescript-unavailable-file-input" => Ok("typescript-unavailable-file-input"),
            _ => Err(de::Error::custom("unknown cached TypeScript test reason")),
        })
        .collect()
}

fn playwright(module: &str) -> bool {
    matches!(module, "@playwright/test" | "playwright/test")
}

fn config_runner(module: &str) -> Option<&'static str> {
    match module {
        "vitest/config" => Some("vitest"),
        "vite" => Some("vite"),
        module if playwright(module) => Some("playwright"),
        _ => None,
    }
}

fn module_reason(module: &str) -> Option<&'static str> {
    match module.strip_prefix("node:").unwrap_or(module) {
        "http" | "https" | "http2" | "net" | "tls" | "dgram" | "dns" | "dns/promises"
        | "undici" | "node-fetch" | "ws" | "axios" => Some("network-input"),
        "child_process" | "worker_threads" | "cluster" => Some("process-input"),
        _ => None,
    }
}

fn runtime_import(module: &str, facts: &mut SourceTestFacts) {
    if playwright(module) {
        facts.runner = Some("playwright");
    }
    facts.native_reasons.extend(module_reason(module));
    match module.strip_prefix("node:").unwrap_or(module) {
        "fs" | "fs/promises" => facts.opaque_inputs.push("typescript-unanchored-read"),
        "vitest" => facts.native_reasons.push("dynamic-test-registration"),
        _ => {}
    }
}

fn registration_name(name: &str) -> bool {
    matches!(name, "test" | "it" | "describe" | "suite" | "bench")
}

fn modifier(name: Option<&str>) -> Option<&'static str> {
    match name {
        Some("skip" | "skipIf" | "runIf") => Some("test-skip"),
        Some("only") => Some("test-only"),
        Some("todo") => Some("test-todo"),
        Some("concurrent" | "sequential" | "shuffle") => None,
        _ => Some("dynamic-test-registration"),
    }
}

fn member<'a, 'b>(value: &'b Expression<'a>) -> Option<(&'b Expression<'a>, Option<&'b str>)> {
    match value {
        Expression::StaticMemberExpression(expr) => {
            Some((&expr.object, Some(expr.property.name.as_str())))
        }
        Expression::ComputedMemberExpression(expr) => Some((
            &expr.object,
            literal(expr.expression.get_inner_expression()),
        )),
        _ => None,
    }
}

fn import_meta(value: &Expression<'_>, property: &str) -> bool {
    matches!(
        member(value),
        Some((Expression::MetaProperty(meta), Some(name))) if meta.meta.name == "import" && name == property
    )
}

struct Registration {
    suite: bool,
    reasons: BTreeSet<&'static str>,
}

struct Scanner<'a, 's> {
    semantic: &'s Semantic<'a>,
    bindings: BTreeMap<SymbolId, (&'a str, &'a str)>,
}

impl<'a> Scanner<'a, '_> {
    fn symbol(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        id.reference_id
            .get()
            .and_then(|id| self.semantic.scoping().get_reference(id).symbol_id())
    }

    fn global(&self, expr: &Expression<'_>, name: &str) -> bool {
        matches!(expr, Expression::Identifier(id) if id.name == name && self.symbol(id).is_none())
    }

    fn binding<'b>(&self, expr: &'b Expression<'a>) -> Option<(&'a str, Cow<'b, str>)>
    where
        'a: 'b,
    {
        let expr = expr.get_inner_expression();
        if let Expression::Identifier(id) = expr {
            let &(module, name) = self.bindings.get(&self.symbol(id)?)?;
            return Some((module, Cow::Borrowed(name)));
        }
        let (object, property) = member(expr)?;
        let property = property?;
        let (module, name) = self.binding(object)?;
        let name = match name.as_ref() {
            "" | "default" => Cow::Borrowed(property),
            name => Cow::Owned(format!("{name}.{property}")),
        };
        Some((module, name))
    }

    fn path(&self, expr: &Expression<'a>, seen: &mut BTreeSet<SymbolId>) -> Option<(bool, String)> {
        let expr = expr.get_inner_expression();
        if let Some(text) = literal(expr) {
            return Some((false, text.to_owned()));
        }
        if import_meta(expr, "dirname") || self.global(expr, "__dirname") {
            return Some((true, ".".to_owned()));
        }
        match expr {
            Expression::Identifier(id) => {
                let sym = self.symbol(id)?;
                let AstKind::VariableDeclarator(decl) =
                    self.semantic.symbol_declaration(sym).kind()
                else {
                    return None;
                };
                if decl.kind != VariableDeclarationKind::Const || !seen.insert(sym) {
                    return None;
                }
                self.path(decl.init.as_ref()?, seen)
            }
            Expression::CallExpression(call) => {
                if let Some((base, Some("cwd"))) = member(&call.callee)
                    && self.global(base, "process")
                    && call.arguments.is_empty()
                {
                    return Some((false, ".".to_owned()));
                }
                let (module, name) = self.binding(&call.callee)?;
                if !matches!(module, "path" | "node:path")
                    || !matches!(name.as_ref(), "join" | "resolve")
                {
                    return None;
                }
                let mut args = call.arguments.iter();
                let (source, mut path) = self.path(args.next()?.as_expression()?, seen)?;
                for arg in args {
                    let next = literal(arg.as_expression()?.get_inner_expression())?;
                    if next.starts_with('/') {
                        return None;
                    }
                    path.push('/');
                    path.push_str(next);
                }
                Some((source, path))
            }
            Expression::NewExpression(new)
                if self.global(&new.callee, "URL") && new.arguments.len() == 2 =>
            {
                let text = literal(new.arguments[0].as_expression()?.get_inner_expression())?;
                let base = new.arguments[1].as_expression()?;
                if (text.starts_with("./") || text.starts_with("../"))
                    && !text.contains(['?', '#', '%'])
                    && import_meta(base, "url")
                {
                    return Some((true, text.to_owned()));
                }
                None
            }
            _ => None,
        }
    }

    fn registration(&self, expr: &Expression<'a>) -> Option<Registration> {
        let expr = expr.get_inner_expression();
        if let Some((module, name)) = self.binding(expr)
            && module == "vitest"
            && registration_name(name.as_ref())
        {
            return Some(Registration {
                suite: matches!(name.as_ref(), "describe" | "suite"),
                reasons: BTreeSet::new(),
            });
        }
        if let Expression::Identifier(id) = expr
            && self.symbol(id).is_none()
            && registration_name(id.name.as_str())
        {
            return Some(Registration {
                suite: matches!(id.name.as_str(), "describe" | "suite"),
                reasons: BTreeSet::new(),
            });
        }
        if let Some((object, name)) = member(expr) {
            let mut found = self.registration(object)?;
            found.reasons.extend(modifier(name));
            return Some(found);
        }
        let base = match expr {
            Expression::CallExpression(call) => &call.callee,
            Expression::TaggedTemplateExpression(tag) => &tag.tag,
            _ => return None,
        };
        let mut found = self.registration(base)?;
        found.reasons.insert("dynamic-test-registration");
        Some(found)
    }

    fn registration_context(&self, id: NodeId) -> bool {
        use AstKind::{
            ArrowFunctionExpression, CallExpression, ConditionalExpression, DoWhileStatement,
            ForInStatement, ForOfStatement, ForStatement, Function, IfStatement, LogicalExpression,
            SwitchStatement, TryStatement, WhileStatement,
        };
        for node in self.semantic.nodes().ancestors(id) {
            match node.kind() {
                IfStatement(_)
                | ConditionalExpression(_)
                | SwitchStatement(_)
                | TryStatement(_)
                | DoWhileStatement(_)
                | ForInStatement(_)
                | ForOfStatement(_)
                | ForStatement(_)
                | WhileStatement(_)
                | LogicalExpression(_) => return false,
                ArrowFunctionExpression(_) | Function(_) => {
                    let parent = self.semantic.nodes().parent_kind(node.id());
                    if !matches!(parent, CallExpression(call) if
                        self.registration(&call.callee).is_some_and(|found| found.suite && found.reasons.is_empty())
                        && call.arguments.iter().any(|arg| arg.span() == node.span()))
                    {
                        return false;
                    }
                }
                _ => {}
            }
        }
        true
    }

    fn registration_value(&self, id: NodeId, span: Span) -> bool {
        let mut expression = span;
        for node in self.semantic.nodes().ancestors(id) {
            match node.kind() {
                AstKind::StaticMemberExpression(member) if member.object.span() == expression => {}
                AstKind::ComputedMemberExpression(member) if member.object.span() == expression => {
                }
                AstKind::ParenthesizedExpression(_)
                | AstKind::TSAsExpression(_)
                | AstKind::TSSatisfiesExpression(_)
                | AstKind::TSNonNullExpression(_) => {}
                AstKind::CallExpression(call) => return call.callee.span() != expression,
                _ => return true,
            }
            expression = node.span();
        }
        true
    }

    fn call_input(
        &self,
        callee: &Expression<'a>,
        first: Option<&Expression<'a>>,
        facts: &mut SourceTestFacts,
    ) {
        let callee = callee.get_inner_expression();
        let binding = self.binding(callee);
        let network = |name: &str| {
            matches!(
                name,
                "fetch" | "WebSocket" | "XMLHttpRequest" | "EventSource"
            )
        };
        if matches!(callee, Expression::Identifier(id) if self.symbol(id).is_none() && network(id.name.as_str()))
            || matches!(member(callee), Some((Expression::Identifier(id), Some(name))) if
                self.symbol(id).is_none() && matches!(id.name.as_str(), "globalThis" | "window" | "self" | "global")
                && network(name))
        {
            facts.native_reasons.push("network-input");
        }
        if let Some((module, name)) = binding {
            facts.native_reasons.extend(module_reason(module));
            if matches!(
                module.strip_prefix("node:").unwrap_or(module),
                "fs" | "fs/promises"
            ) {
                let name = name.strip_prefix("promises.").unwrap_or(&name);
                if matches!(
                    name,
                    "access"
                        | "accessSync"
                        | "existsSync"
                        | "lstat"
                        | "lstatSync"
                        | "open"
                        | "openSync"
                        | "readFile"
                        | "readFileSync"
                        | "stat"
                        | "statSync"
                        | "readlink"
                        | "readlinkSync"
                ) {
                    let input = first.and_then(|expr| self.path(expr, &mut BTreeSet::new()));
                    if let Some((source, path)) = input.filter(|(_, path)| {
                        !path.is_empty() && !path.starts_with('/') && !path.contains([':', '\\'])
                    }) {
                        if source {
                            facts.source_inputs.push(path)
                        } else {
                            facts.cwd_inputs.push(path)
                        }
                    } else {
                        facts.opaque_inputs.push("typescript-unanchored-read");
                    }
                } else if matches!(
                    name,
                    "createReadStream"
                        | "glob"
                        | "globSync"
                        | "opendir"
                        | "opendirSync"
                        | "readdir"
                        | "readdirSync"
                        | "realpath"
                        | "realpathSync"
                        | "watch"
                        | "watchFile"
                ) {
                    facts.opaque_inputs.push("typescript-unanchored-read");
                }
            }
        }
    }

    fn static_value(&self, expr: &Expression<'a>) -> Value {
        let expr = expr.get_inner_expression();
        if let Some(value) = literal(expr) {
            return json!(value);
        }
        if self.binding(expr).is_some_and(|(module, name)| {
            module == "vitest/config" && name == "configDefaults.exclude"
        }) {
            return json!(VITEST_EXCLUDES);
        }
        match expr {
            Expression::BooleanLiteral(value) => json!(value.value),
            Expression::NumericLiteral(value) => json!(value.value),
            Expression::ObjectExpression(object) => {
                let mut options = Map::new();
                for entry in &object.properties {
                    let ObjectPropertyKind::ObjectProperty(entry) = entry else {
                        return Value::Null;
                    };
                    if entry.computed
                        || entry.method
                        || entry.shorthand
                        || entry.kind != PropertyKind::Init
                    {
                        return Value::Null;
                    }
                    let name = match &entry.key {
                        PropertyKey::StaticIdentifier(name) => name.name.as_str(),
                        PropertyKey::StringLiteral(text) => text.value.as_str(),
                        _ => return Value::Null,
                    };
                    if name.starts_with('$') || name == "__proto__" {
                        return Value::Null;
                    }
                    options.insert(name.to_owned(), self.static_value(&entry.value));
                }
                Value::Object(options)
            }
            Expression::ArrayExpression(array) => {
                let mut options = Vec::new();
                for entry in &array.elements {
                    if let ArrayExpressionElement::SpreadElement(spread) = entry {
                        if !self
                            .binding(&spread.argument)
                            .is_some_and(|(module, name)| {
                                module == "vitest/config" && name == "configDefaults.exclude"
                            })
                        {
                            return Value::Null;
                        }
                        options.extend(VITEST_EXCLUDES.map(|pattern| json!(pattern)));
                    } else {
                        options.push(
                            entry
                                .as_expression()
                                .map_or(Value::Null, |expr| self.static_value(expr)),
                        );
                    }
                }
                Value::Array(options)
            }
            Expression::CallExpression(_) => self
                .path(expr, &mut BTreeSet::new())
                .filter(|(source, _)| *source)
                .map_or(Value::Null, |(_, path)| json!({"$configPath": path})),
            _ => Value::Null,
        }
    }

    fn config(&self, program: &'a Program<'a>, facts: &mut SourceTestFacts) {
        let Some(exported) = program.body.iter().find_map(|stmt| match stmt {
            Statement::ExportDefaultDeclaration(export) => export.declaration.as_expression(),
            _ => None,
        }) else {
            return;
        };
        let mut expr = exported.get_inner_expression();
        if let Expression::CallExpression(call) = expr {
            facts.config_runner = self.binding(&call.callee).and_then(|(module, name)| {
                if name != "defineConfig" {
                    return None;
                }
                config_runner(module)
            });
            if facts.config_runner.is_none() || call.arguments.len() != 1 {
                return;
            }
            let Some(arg) = call.arguments.first().and_then(Argument::as_expression) else {
                return;
            };
            expr = arg.get_inner_expression();
        }
        if matches!(expr, Expression::ObjectExpression(_))
            && program.body.iter().all(|stmt| match stmt {
                Statement::ImportDeclaration(import) => {
                    let module = import.source.value.as_str();
                    import.import_kind.is_type()
                        || matches!(module, "path" | "node:path")
                        || config_runner(module).is_some()
                }
                _ => matches!(
                    stmt,
                    Statement::ExportDefaultDeclaration(_)
                        | Statement::TSInterfaceDeclaration(_)
                        | Statement::TSTypeAliasDeclaration(_)
                        | Statement::EmptyStatement(_)
                ),
            })
            && let Value::Object(options) = self.static_value(expr)
        {
            facts.config_options = Some(options);
        }
    }
}

pub(super) fn scan_test_facts<'a>(
    program: &'a Program<'a>,
    semantic: &Semantic<'a>,
) -> SourceTestFacts {
    let mut scanner = Scanner {
        semantic,
        bindings: BTreeMap::new(),
    };
    let mut facts = SourceTestFacts::default();
    for stmt in &program.body {
        let Statement::ImportDeclaration(import) = stmt else {
            continue;
        };
        if import.import_kind.is_type() {
            continue;
        }
        let module = import.source.value.as_str();
        if playwright(module) {
            facts.runner = Some("playwright");
        }
        if module == "vitest" {
            facts.runner.get_or_insert("vitest");
        }
        for binding in import.specifiers.iter().flatten() {
            let (local, name) = match binding {
                ImportDeclarationSpecifier::ImportSpecifier(spec)
                    if !spec.import_kind.is_type() =>
                {
                    (&spec.local, spec.imported.name().as_str())
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(spec) => {
                    (&spec.local, "default")
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(spec) => (&spec.local, ""),
                _ => continue,
            };
            if let Some(id) = local.symbol_id.get() {
                scanner.bindings.insert(id, (module, name));
            }
        }
    }
    for node in semantic.nodes().iter() {
        match node.kind() {
            AstKind::CallExpression(call) => {
                let first = call.arguments.first().and_then(Argument::as_expression);
                scanner.call_input(&call.callee, first, &mut facts);
                if scanner.global(&call.callee, "require")
                    && let Some(module) =
                        first.and_then(|expr| literal(expr.get_inner_expression()))
                {
                    runtime_import(module, &mut facts);
                }
                if let Some(found) = scanner.registration(&call.callee) {
                    if found.reasons.is_empty()
                        && (first
                            .and_then(|expr| literal(expr.get_inner_expression()))
                            .is_none()
                            || !scanner.registration_context(node.id())
                            || call.optional)
                    {
                        facts.native_reasons.push("dynamic-test-registration");
                    }
                    facts.native_reasons.extend(found.reasons);
                }
            }
            AstKind::NewExpression(call) => scanner.call_input(
                &call.callee,
                call.arguments.first().and_then(Argument::as_expression),
                &mut facts,
            ),
            AstKind::ImportExpression(import) => {
                if let Some(module) = literal(import.source.get_inner_expression()) {
                    runtime_import(module, &mut facts);
                }
            }
            AstKind::ExportAllDeclaration(export)
                if !export.export_kind.is_type() && export.source.value == "vitest" =>
            {
                facts.native_reasons.push("dynamic-test-registration")
            }
            AstKind::ExportNamedDeclaration(export)
                if !export.export_kind.is_type()
                    && export
                        .source
                        .as_ref()
                        .is_some_and(|source| source.value == "vitest")
                    && export.specifiers.iter().any(|spec| {
                        !spec.export_kind.is_type() && registration_name(spec.local.name().as_str())
                    }) =>
            {
                facts.native_reasons.push("dynamic-test-registration")
            }
            AstKind::IdentifierReference(id)
                if scanner
                    .symbol(id)
                    .and_then(|symbol| scanner.bindings.get(&symbol))
                    .is_some_and(|&(module, name)| {
                        module == "vitest" && registration_name(name)
                    })
                    && scanner.registration_value(node.id(), id.span) =>
            {
                facts.native_reasons.push("dynamic-test-registration");
            }
            AstKind::StaticMemberExpression(member) => {
                if member.property.name == "env"
                    && (scanner.global(&member.object, "process")
                        || matches!(&member.object, Expression::MetaProperty(meta) if meta.meta.name == "import"))
                {
                    facts.native_reasons.push("environment-input");
                }
                if let Some((module, _)) = scanner.binding(&member.object)
                    && module == "vitest"
                    && registration_name(member.property.name.as_str())
                    && scanner.registration_value(node.id(), member.span)
                {
                    facts.native_reasons.push("dynamic-test-registration");
                }
            }
            AstKind::ComputedMemberExpression(member)
                if literal(&member.expression) == Some("env")
                    && scanner.global(&member.object, "process") =>
            {
                facts.native_reasons.push("environment-input")
            }
            _ => {}
        }
    }
    if facts.runner == Some("playwright") {
        facts.native_reasons.push("playwright");
    }
    scanner.config(program, &mut facts);
    facts.native_reasons.sort_unstable();
    facts.native_reasons.dedup();
    facts.opaque_inputs.sort_unstable();
    facts.opaque_inputs.dedup();
    facts.source_inputs.sort_unstable();
    facts.source_inputs.dedup();
    facts.cwd_inputs.sort_unstable();
    facts.cwd_inputs.dedup();
    facts
}
