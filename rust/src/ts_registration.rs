//! The tracked, bounded registration forms for Vitest file-level results.

use super::*;
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

const EXPRESSION_BUDGET: usize = 8192;

pub(super) struct Registration {
    suite: bool,
    pub(super) factory: bool,
    parameterized: bool,
    pub(super) reasons: BTreeSet<&'static str>,
}

impl<'a> Scanner<'a, '_> {
    fn direct_registration(&self, expr: &Expression<'a>) -> Option<Registration> {
        let expr = expr.get_inner_expression();
        let name = if let Some((module, name)) = self.binding(expr) {
            (module == "vitest" && registration_name(&name)).then_some(name)
        } else if let Expression::Identifier(id) = expr {
            (self.symbol(id).is_none() && registration_name(id.name.as_str()))
                .then(|| Cow::Borrowed(id.name.as_str()))
        } else {
            None
        };
        if let Some(name) = name {
            return Some(Registration {
                suite: matches!(name.as_ref(), "describe" | "suite"),
                factory: false,
                parameterized: false,
                reasons: BTreeSet::new(),
            });
        }
        let (base, name) = member(expr)?;
        let mut found = self.direct_registration(base)?;
        add_modifier(&mut found, name);
        Some(found)
    }

    pub(super) fn registration(&self, expr: &Expression<'a>) -> Option<Registration> {
        let expr = expr.get_inner_expression();
        if let Some(found) = self.direct_registration(expr) {
            return Some(found);
        }
        if let Some((object, name)) = member(expr) {
            let mut found = self.registration(object)?;
            add_modifier(&mut found, name);
            return Some(found);
        }
        let (base, call) = match expr {
            Expression::CallExpression(call) => (&call.callee, Some(call.as_ref())),
            Expression::TaggedTemplateExpression(tag) => (&tag.tag, None),
            _ => return None,
        };
        let mut found = self.registration(base)?;
        let is_closed_table = found.factory
            && call.is_some_and(|call| {
                !call.optional
                    && matches!(call.arguments.as_slice(), [table] if
                table.as_expression().is_some_and(|table| self.bounded_table(table)))
            });
        found.factory = false;
        found.parameterized |= is_closed_table;
        if !is_closed_table {
            found.reasons.insert("dynamic-test-registration");
        }
        Some(found)
    }

    pub(super) fn static_registration(&self, id: NodeId, title: &Expression<'a>) -> bool {
        self.registration_context(id, true).is_some_and(|bindings| {
            let mut fuel = EXPRESSION_BUDGET;
            self.data_shape(title, &bindings, 32, &mut fuel) == Some(Shape::String)
        })
    }

    fn registration_context(&self, id: NodeId, allow_helper: bool) -> Option<Bindings> {
        let mut bindings = Bindings::new();
        let mut loops = Vec::new();
        let nodes = self.semantic.nodes();
        let span = nodes.get_node(id).span();
        for node in nodes.ancestors(id) {
            match node.kind() {
                AstKind::ForOfStatement(loop_) => {
                    if span.start < loop_.body.span().start {
                        return None;
                    }
                    let (symbol, shape) = self.loop_binding(loop_)?;
                    bindings.insert(symbol, shape);
                    loops.push(&loop_.body);
                }
                AstKind::IfStatement(_)
                | AstKind::ConditionalExpression(_)
                | AstKind::SwitchStatement(_)
                | AstKind::TryStatement(_)
                | AstKind::DoWhileStatement(_)
                | AstKind::ForInStatement(_)
                | AstKind::ForStatement(_)
                | AstKind::WhileStatement(_)
                | AstKind::LogicalExpression(_)
                | AstKind::ChainExpression(_) => return None,
                AstKind::ArrowFunctionExpression(_) | AstKind::Function(_) => {
                    let (parent, span) = self.outer_use(node.id());
                    let is_suite = matches!(parent.kind(), AstKind::CallExpression(call) if
                        !call.optional
                        && call.arguments.iter().any(|arg| arg.span() == span)
                        && self.registration(&call.callee).is_some_and(|found|
                            found.suite && !found.factory && found.reasons.is_empty()));
                    if !is_suite {
                        if !allow_helper {
                            return None;
                        }
                        bindings.extend(self.helper_bindings(node.id())?);
                        break;
                    }
                }
                _ => {}
            }
        }
        loops
            .into_iter()
            .all(|body| self.registration_statement(body, &bindings, 32))
            .then_some(bindings)
    }

    fn outer_use(&self, id: NodeId) -> (&oxc_semantic::AstNode<'a>, Span) {
        let nodes = self.semantic.nodes();
        let mut child = nodes.get_node(id);
        let mut parent = nodes.parent_node(id);
        while transparent(parent.kind()) {
            child = parent;
            parent = nodes.parent_node(parent.id());
        }
        (parent, child.span())
    }

    fn helper_bindings(&self, id: NodeId) -> Option<Bindings> {
        let nodes = self.semantic.nodes();
        let (name, parameters, body, initialized) = match nodes.kind(id) {
            AstKind::Function(function)
                if function.is_declaration() && !function.r#async && !function.generator =>
            {
                (
                    function.id.as_ref()?,
                    &function.params,
                    function.body.as_ref()?,
                    None,
                )
            }
            AstKind::ArrowFunctionExpression(arrow) if !arrow.r#async => {
                let (parent, span) = self.outer_use(id);
                let AstKind::VariableDeclarator(declaration) = parent.kind() else {
                    return None;
                };
                let BindingPattern::BindingIdentifier(name) = &declaration.id else {
                    return None;
                };
                if declaration.kind != VariableDeclarationKind::Const
                    || declaration.init.as_ref()?.span() != span
                {
                    return None;
                }
                (name.as_ref(), &arrow.params, &arrow.body, Some(span.end))
            }
            _ => return None,
        };
        if parameters.rest.is_some() || self.exported(name, id) {
            return None;
        }
        let parameters = self.parameter_symbols(parameters)?;
        if parameters.iter().any(|symbol| {
            self.semantic
                .scoping()
                .get_resolved_references(*symbol)
                .any(|reference| reference.is_write())
        }) {
            return None;
        }
        let mut shapes: Option<Vec<Shape>> = None;
        for reference in self
            .semantic
            .scoping()
            .get_resolved_references(name.symbol_id.get()?)
        {
            let (parent, span) = self.outer_use(reference.node_id());
            let AstKind::CallExpression(call) = parent.kind() else {
                return None;
            };
            if reference.is_write()
                || call.optional
                || call.callee.span() != span
                || initialized.is_some_and(|end| end > span.start)
                || call.arguments.len() != parameters.len()
            {
                return None;
            }
            let bindings = self.registration_context(parent.id(), false)?;
            let shapes_at_call = call
                .arguments
                .iter()
                .map(|argument| {
                    let mut fuel = EXPRESSION_BUDGET;
                    let argument = argument.as_expression()?;
                    let shape = self.data_shape(argument, &bindings, 32, &mut fuel)?;
                    (shape != Shape::Data).then_some(shape)
                })
                .collect::<Option<Vec<_>>>()?;
            if let Some(existing) = &mut shapes {
                for (shape, incoming) in existing.iter_mut().zip(shapes_at_call) {
                    *shape = combine(*shape, incoming);
                }
            } else {
                shapes = Some(shapes_at_call);
            }
        }
        let bindings = parameters.into_iter().zip(shapes?).collect::<Bindings>();
        (!body.statements.is_empty()
            && body
                .statements
                .iter()
                .all(|statement| self.registration_statement(statement, &bindings, 32)))
        .then_some(bindings)
    }

    fn exported(&self, name: &BindingIdentifier<'_>, declaration: NodeId) -> bool {
        let nodes = self.semantic.nodes();
        if nodes
            .ancestors(declaration)
            .take_while(|node| !matches!(node.kind(), AstKind::Program(_)))
            .any(|node| {
                matches!(
                    node.kind(),
                    AstKind::ExportNamedDeclaration(_) | AstKind::ExportDefaultDeclaration(_)
                )
            })
        {
            return true;
        }
        nodes
            .program()
            .body
            .iter()
            .any(|statement| match statement {
                Statement::ExportNamedDeclaration(export)
                    if !export.export_kind.is_type() && export.source.is_none() =>
                {
                    export.specifiers.iter().any(|specifier| {
                        !specifier.export_kind.is_type() && specifier.local.name() == name.name
                    })
                }
                Statement::ExportDefaultDeclaration(export) => {
                    export.declaration.as_expression().is_some_and(|expr| {
                        matches!(expr.get_inner_expression(),
                    Expression::Identifier(reference) if reference.name == name.name)
                    })
                }
                _ => false,
            })
    }

    fn loop_binding(&self, loop_: &ForOfStatement<'a>) -> Option<(SymbolId, Shape)> {
        let ForStatementLeft::VariableDeclaration(declaration) = &loop_.left else {
            return None;
        };
        let [binding] = declaration.declarations.as_slice() else {
            return None;
        };
        let BindingPattern::BindingIdentifier(binding) = &binding.id else {
            return None;
        };
        if loop_.r#await || declaration.kind != VariableDeclarationKind::Const {
            return None;
        }
        let mut fuel = EXPRESSION_BUDGET;
        if !self.closed_rows(&loop_.right, 32, &mut fuel) {
            return None;
        }
        let mut table = &loop_.right;
        while let Expression::Identifier(id) = table.get_inner_expression() {
            (_, table) = self.constant_initializer(id)?;
        }
        let Expression::ArrayExpression(table) = table.get_inner_expression() else {
            return None;
        };
        let mut fuel = EXPRESSION_BUDGET;
        let mut rows = table
            .elements
            .iter()
            .map(|row| self.data_shape(row.as_expression()?, &Bindings::new(), 32, &mut fuel));
        let first = rows.next()??;
        let shape = rows.try_fold(first, |current, row| Some(combine(current, row?)))?;
        Some((binding.symbol_id.get()?, shape))
    }

    fn registration_statement(
        &self,
        statement: &Statement<'a>,
        bindings: &Bindings,
        depth: u8,
    ) -> bool {
        if depth == 0 {
            return false;
        }
        let mut fuel = EXPRESSION_BUDGET;
        match statement {
            Statement::BlockStatement(block) => {
                !block.body.is_empty()
                    && block.body.iter().all(|statement| {
                        self.registration_statement(statement, bindings, depth - 1)
                    })
            }
            Statement::ForOfStatement(loop_) => {
                let Some((symbol, shape)) = self.loop_binding(loop_) else {
                    return false;
                };
                let mut bindings = bindings.clone();
                bindings.insert(symbol, shape);
                self.registration_statement(&loop_.body, &bindings, depth - 1)
            }
            Statement::VariableDeclaration(declaration) => {
                declaration.kind == VariableDeclarationKind::Const
                    && declaration.declarations.iter().all(|declaration| {
                        matches!(&declaration.id, BindingPattern::BindingIdentifier(_))
                            && declaration.init.as_ref().is_some_and(|value| {
                                self.data_shape(value, bindings, 32, &mut fuel).is_some()
                            })
                    })
            }
            Statement::ExpressionStatement(statement) => {
                let Expression::CallExpression(call) = statement.expression.get_inner_expression()
                else {
                    return false;
                };
                !call.optional
                    && self.registration(&call.callee).is_some_and(|found| {
                        !found.factory && !found.reasons.contains("dynamic-test-registration")
                    })
                    && call.arguments.iter().all(|argument| {
                        argument
                            .as_expression()
                            .is_some_and(|expr| self.closed_argument(expr, bindings, &mut fuel))
                    })
            }
            _ => false,
        }
    }

    fn closed_argument(
        &self,
        expr: &Expression<'a>,
        bindings: &Bindings,
        fuel: &mut usize,
    ) -> bool {
        match expr.get_inner_expression() {
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => true,
            Expression::Identifier(id) => {
                if self.symbol(id).is_some_and(|symbol| matches!(
                    self.semantic.symbol_declaration(symbol).kind(),
                    AstKind::Function(function) if function.is_declaration() && function.body.is_some()
                )) {
                    return true;
                }
                if self.constant_initializer(id).is_some_and(|(_, init)| {
                    matches!(
                        init.get_inner_expression(),
                        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
                    )
                }) {
                    return true;
                }
                self.data_shape(expr, bindings, 32, fuel).is_some()
            }
            _ => self.data_shape(expr, bindings, 32, fuel).is_some(),
        }
    }

    fn parameter_symbols(&self, parameters: &FormalParameters<'a>) -> Option<Vec<SymbolId>> {
        parameters
            .items
            .iter()
            .map(|param| {
                if param.initializer.is_some() {
                    return None;
                }
                let BindingPattern::BindingIdentifier(identifier) = &param.pattern else {
                    return None;
                };
                identifier.symbol_id.get()
            })
            .collect()
    }

    pub(super) fn registration_value(&self, id: NodeId, span: Span) -> bool {
        !self.called_as_callee(id, span, true)
    }

    pub(super) fn immediately_called(&self, id: NodeId, span: Span) -> bool {
        self.called_as_callee(id, span, false)
    }

    fn called_as_callee(&self, id: NodeId, mut span: Span, allow_members: bool) -> bool {
        for node in self.semantic.nodes().ancestors(id) {
            match node.kind() {
                AstKind::StaticMemberExpression(member)
                    if allow_members && member.object.span() == span => {}
                AstKind::ComputedMemberExpression(member)
                    if allow_members && member.object.span() == span => {}
                kind if transparent(kind) => {}
                AstKind::CallExpression(call) => return call.callee.span() == span,
                _ => return false,
            }
            span = node.span();
        }
        false
    }

    fn bounded_table(&self, expr: &Expression<'a>) -> bool {
        let mut remaining = EXPRESSION_BUDGET;
        let expr = expr.get_inner_expression();
        if let Expression::CallExpression(call) = expr {
            let Some((receiver, Some("map"))) = member(call.callee.get_inner_expression()) else {
                return false;
            };
            return self.pure_mapper(call, &mut remaining)
                && self.closed_rows(receiver, 32, &mut remaining);
        }
        self.closed_rows(expr, 32, &mut remaining)
    }

    fn constant_initializer(
        &self,
        id: &IdentifierReference<'_>,
    ) -> Option<(SymbolId, &'a Expression<'a>)> {
        let symbol = self.symbol(id)?;
        let AstKind::VariableDeclarator(declaration) =
            self.semantic.symbol_declaration(symbol).kind()
        else {
            return None;
        };
        if declaration.kind != VariableDeclarationKind::Const
            || declaration.id.get_binding_identifier().is_none()
            || declaration.span.start >= id.span.start
        {
            return None;
        }
        Some((symbol, declaration.init.as_ref()?))
    }

    fn closed_rows(&self, expr: &Expression<'a>, depth: u8, fuel: &mut usize) -> bool {
        if depth == 0 || !consume(fuel) {
            return false;
        }
        match expr.get_inner_expression() {
            Expression::ArrayExpression(table) => {
                !table.elements.is_empty()
                    && table.elements.iter().all(|row| {
                        row.as_expression().is_some_and(|row| {
                            self.data_shape(row, &Bindings::new(), depth - 1, fuel)
                                .is_some()
                        })
                    })
            }
            Expression::Identifier(id) => {
                self.constant_initializer(id).is_some_and(|(symbol, init)| {
                    let declaration = self.semantic.symbol_declaration(symbol);
                    let AstKind::VariableDeclarator(variable) = declaration.kind() else {
                        return false;
                    };
                    let BindingPattern::BindingIdentifier(name) = &variable.id else {
                        return false;
                    };
                    !self.exported(name, declaration.id())
                        && self.semantic.scoping().get_resolved_references(symbol).all(
                            |reference| {
                                !reference.is_write() && self.table_reference(reference.node_id())
                            },
                        )
                        && self.closed_rows(init, depth - 1, fuel)
                })
            }
            _ => false,
        }
    }

    fn table_reference(&self, id: NodeId) -> bool {
        let nodes = self.semantic.nodes();
        let mut span = nodes.get_node(id).span();
        let mut parents = nodes.ancestors(id);
        while let Some(node) = parents.next() {
            match node.kind() {
                kind if transparent(kind) => span = node.span(),
                AstKind::CallExpression(call) => return self.table_argument(call, span),
                AstKind::ForOfStatement(loop_) => return loop_.right.span() == span,
                AstKind::StaticMemberExpression(part)
                    if part.object.span() == span
                        && part.property.name == "map"
                        && !part.optional =>
                {
                    let Some(call_node) = parents.next() else {
                        return false;
                    };
                    let AstKind::CallExpression(call) = call_node.kind() else {
                        return false;
                    };
                    let mut fuel = EXPRESSION_BUDGET;
                    if call.callee.span() != node.span() || !self.pure_mapper(call, &mut fuel) {
                        return false;
                    }
                    span = call_node.span();
                    for outer in parents {
                        match outer.kind() {
                            kind if transparent(kind) => span = outer.span(),
                            AstKind::CallExpression(factory) => {
                                return self.table_argument(factory, span);
                            }
                            _ => return false,
                        }
                    }
                    return false;
                }
                AstKind::ComputedMemberExpression(part)
                    if part.object.span() == span
                        && !part.optional
                        && numeric_index(&part.expression) =>
                {
                    return !parents.any(|ancestor| {
                        modifies(ancestor.kind(), node.span())
                            || matches!(ancestor.kind(), AstKind::CallExpression(call)
                            if contains(call.callee.span(), node.span()))
                    });
                }
                _ => return false,
            }
        }
        false
    }

    fn table_argument(&self, call: &CallExpression<'a>, span: Span) -> bool {
        !call.optional
            && matches!(call.arguments.as_slice(), [argument] if argument.span() == span)
            && self.immediately_called(call.node_id.get(), call.span)
            && self
                .direct_registration(&call.callee)
                .is_some_and(|registration| registration.factory)
    }

    fn pure_mapper(&self, call: &CallExpression<'a>, fuel: &mut usize) -> bool {
        let [callback] = call.arguments.as_slice() else {
            return false;
        };
        let Some(Expression::ArrowFunctionExpression(mapper)) = callback
            .as_expression()
            .map(Expression::get_inner_expression)
        else {
            return false;
        };
        if call.optional
            || mapper.r#async
            || !mapper.expression
            || mapper.params.rest.is_some()
            || !(1..=2).contains(&mapper.params.items.len())
        {
            return false;
        }
        let Some(parameters) = self.parameter_symbols(&mapper.params) else {
            return false;
        };
        let bindings = parameters
            .into_iter()
            .map(|symbol| (symbol, Shape::Data))
            .collect();
        matches!(mapper.body.statements.as_slice(), [Statement::ExpressionStatement(statement)] if
            self.data_shape(&statement.expression, &bindings, 32, fuel).is_some())
    }

    fn data_shape(
        &self,
        expr: &Expression<'a>,
        bindings: &Bindings,
        depth: u8,
        fuel: &mut usize,
    ) -> Option<Shape> {
        if depth == 0 || !consume(fuel) {
            return None;
        }
        let expr = expr.get_inner_expression();
        let depth = depth - 1;
        match expr {
            Expression::Identifier(id) => {
                if let Some(shape) = self.symbol(id).and_then(|symbol| bindings.get(&symbol)) {
                    Some(*shape)
                } else if self.global(expr, "undefined") {
                    Some(Shape::Scalar)
                } else {
                    let (_, init) = self.constant_initializer(id)?;
                    self.data_shape(init, bindings, depth, fuel)
                }
            }
            Expression::ArrayExpression(array) => array
                .elements
                .iter()
                .all(|entry| {
                    entry
                        .as_expression()
                        .is_some_and(|expr| self.data_shape(expr, bindings, depth, fuel).is_some())
                })
                .then_some(Shape::Array),
            Expression::ObjectExpression(object) => object
                .properties
                .iter()
                .all(|entry| match entry {
                    ObjectPropertyKind::ObjectProperty(entry) => {
                        !entry.method
                            && !entry.shorthand
                            && !entry.computed
                            && entry.kind == PropertyKind::Init
                            && match &entry.key {
                                PropertyKey::StringLiteral(key) => key.value != "__proto__",
                                PropertyKey::StaticIdentifier(key) => key.name != "__proto__",
                                PropertyKey::NumericLiteral(_) => true,
                                _ => false,
                            }
                            && self
                                .data_shape(&entry.value, bindings, depth, fuel)
                                .is_some()
                    }
                    ObjectPropertyKind::SpreadProperty(spread) => {
                        self.data_shape(&spread.argument, bindings, depth, fuel)
                            == Some(Shape::Object)
                    }
                })
                .then_some(Shape::Object),
            Expression::StringLiteral(_) => Some(Shape::String),
            Expression::NullLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::NumericLiteral(_) => Some(Shape::Scalar),
            Expression::TemplateLiteral(template) => template
                .expressions
                .iter()
                .all(|expr| {
                    self.data_shape(expr, bindings, depth, fuel)
                        .is_some_and(Shape::is_scalar)
                })
                .then_some(Shape::String),
            Expression::UnaryExpression(unary)
                if matches!(
                    unary.operator,
                    UnaryOperator::UnaryPlus | UnaryOperator::UnaryNegation
                ) && matches!(
                    unary.argument.get_inner_expression(),
                    Expression::NumericLiteral(_)
                ) =>
            {
                Some(Shape::Scalar)
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let left = self
                    .data_shape(&binary.left, bindings, depth, fuel)
                    .filter(|shape| shape.is_scalar())?;
                let right = self
                    .data_shape(&binary.right, bindings, depth, fuel)
                    .filter(|shape| shape.is_scalar())?;
                Some(if left == Shape::String || right == Shape::String {
                    Shape::String
                } else {
                    Shape::Scalar
                })
            }
            _ => None,
        }
    }
}

fn add_modifier(found: &mut Registration, name: Option<&str>) {
    if matches!(name, Some("each" | "for")) && !found.factory && !found.parameterized {
        found.factory = true;
    } else {
        found.reasons.extend(modifier(name));
        if found.factory && matches!(name, Some("concurrent" | "sequential" | "shuffle")) {
            found.reasons.insert("dynamic-test-registration");
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    String,
    Scalar,
    Array,
    Object,
    Data,
}

type Bindings = BTreeMap<SymbolId, Shape>;

impl Shape {
    fn is_scalar(self) -> bool {
        matches!(self, Self::String | Self::Scalar)
    }
}

fn combine(left: Shape, right: Shape) -> Shape {
    if left == Shape::String && right == Shape::String {
        Shape::String
    } else if left.is_scalar() && right.is_scalar() {
        Shape::Scalar
    } else {
        Shape::Data
    }
}

fn consume(fuel: &mut usize) -> bool {
    let Some(remaining) = fuel.checked_sub(1) else {
        return false;
    };
    *fuel = remaining;
    true
}

fn numeric_index(expr: &Expression<'_>) -> bool {
    matches!(expr.get_inner_expression(), Expression::NumericLiteral(index)
        if index.value >= 0.0 && index.value.fract() == 0.0)
}

fn modifies(kind: AstKind<'_>, access: Span) -> bool {
    let target = match kind {
        AstKind::AssignmentExpression(assign) => assign.left.span(),
        AstKind::UpdateExpression(update) => update.argument.span(),
        AstKind::UnaryExpression(unary) if unary.operator == UnaryOperator::Delete => {
            unary.argument.span()
        }
        AstKind::ForInStatement(statement) => statement.left.span(),
        AstKind::ForOfStatement(statement) => statement.left.span(),
        _ => return false,
    };
    contains(target, access)
}

fn contains(outer: Span, inner: Span) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

fn transparent(kind: AstKind<'_>) -> bool {
    matches!(
        kind,
        AstKind::ParenthesizedExpression(_)
            | AstKind::TSAsExpression(_)
            | AstKind::TSTypeAssertion(_)
            | AstKind::TSSatisfiesExpression(_)
            | AstKind::TSNonNullExpression(_)
    )
}
