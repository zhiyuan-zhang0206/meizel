use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rayon::prelude::*;
use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::parse_module;
use ruff_source_file::LineIndex;
use ruff_text_size::{Ranged, TextSize};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

use crate::engine::{Analysis, analyze};
use crate::model::{
    Code, Diagnostic, Fact, SOURCE_EXTENSIONS, basename, first_component, is_test_file, parent_of,
    within,
};
use crate::policy::load_policy;
use crate::py_resolve::{
    PythonModules, Scope, ScopeArena, absolute_base, dotted_chain, parameter_names,
};
use crate::universe::{MANIFEST, Universe};

const DEFAULT_PROD_ROLES: &[&str] = &["application", "standalone", "templates"];
const PACKAGE_INITS: &[&str] = &["__init__.py"];
const FIXTURE_DECORATORS: &[&str] = &["pytest.fixture", "pytest_asyncio.fixture"];
const PARAMETRIZE: &str = "pytest.mark.parametrize";

pub struct ReachabilityOpts {
    pub targets: Vec<String>,
    pub as_json: bool,
    pub check: bool,
    pub roots: Option<Vec<String>>,
    pub include_inits: bool,
    pub limit: Option<usize>,
}

// ---------------------------------------------------------------------------
// explain
// ---------------------------------------------------------------------------

fn inside_node(path: &str, node: &str) -> bool {
    node.is_empty() || within(path, node)
}

fn group_facts(facts: &[&Fact], outgoing: bool) -> Vec<String> {
    let mut grouped: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for fact in facts {
        if outgoing {
            grouped
                .entry(fact.dst.as_str())
                .or_default()
                .insert(format!("{}:{} {}", fact.src, fact.line, fact.kind.as_str()));
        } else {
            grouped
                .entry(fact.src.as_str())
                .or_default()
                .insert(format!(
                    "{}:{} {} -> {}",
                    fact.src,
                    fact.line,
                    fact.kind.as_str(),
                    fact.dst
                ));
        }
    }
    grouped
        .into_iter()
        .map(|(key, items)| {
            let shown: Vec<String> = items.into_iter().take(3).collect();
            format!("  {key}  <- {}", shown.join("; "))
        })
        .collect()
}

fn local_graph_lines(analysis: &Analysis, node: &str) -> Vec<String> {
    let parent = parent_of(node);
    let name = basename(node);
    let parent_label = if parent.is_empty() { "." } else { parent };
    let where_ = format!("{parent_label}/{MANIFEST}");
    let Some(manifest) = analysis.manifests.get(parent) else {
        return vec![format!(
            "parent {parent_label} has no {MANIFEST}: no local edges, exports only its door"
        )];
    };
    let users: Vec<&str> = manifest
        .uses
        .iter()
        .filter(|(_, targets)| targets.iter().any(|t| first_component(t) == name))
        .map(|(src, _)| src.as_str())
        .collect();
    let mut uses: Vec<&str> = manifest
        .uses
        .iter()
        .filter(|(src, _)| first_component(src) == name)
        .flat_map(|(_, targets)| targets.iter().map(|t| t.as_str()))
        .collect();
    uses.sort();
    let exported = if manifest.export_set.contains(name) {
        "yes"
    } else {
        "no"
    };
    vec![
        format!("parent {parent_label} ({where_})"),
        format!(
            "  declared to use: {}",
            if uses.is_empty() {
                "-".to_string()
            } else {
                uses.join(", ")
            }
        ),
        format!(
            "  declared to be used by: {}",
            if users.is_empty() {
                "-".to_string()
            } else {
                users.join(", ")
            }
        ),
        format!("  exported by parent: {exported}"),
    ]
}

fn directory_lines(analysis: &Analysis, node: &str) -> Vec<String> {
    let manifest = analysis.manifests.get(node);
    let exports = match manifest {
        Some(m) if !m.exports.is_empty() => m.exports.join(", "),
        _ => "-".to_string(),
    };
    let mut lines = vec![format!("exports: {exports} (plus its __init__.py door)")];
    if let Some(m) = manifest {
        lines.push("local graph:".to_string());
        for (src, targets) in &m.uses {
            lines.push(format!("  {src} -> {}", targets.join(", ")));
        }
    }
    lines
}

#[derive(Clone)]
struct InputListAppend {
    line: usize,
    function: String,
    parameter: String,
}

#[derive(Clone)]
struct EvFixtureFunction {
    name: String,
    line: usize,
    registered: Option<String>,
    module_owned: bool,
    parameters_known: bool,
}

#[derive(Clone)]
struct EvFixtureRequest {
    name: String,
    requester_line: usize,
    form: &'static str,
}

#[derive(Default, Clone)]
struct EvFileData {
    input_appends: Vec<InputListAppend>,
    functions: Vec<EvFixtureFunction>,
    requests: Vec<EvFixtureRequest>,
}

fn ev_header_line(
    source: &str,
    line_index: &LineIndex,
    range_start: TextSize,
    decorators: &[ast::Decorator],
) -> usize {
    let Some(last) = decorators.last() else {
        return line_index.line_index(range_start).get();
    };
    let bytes = source.as_bytes();
    let mut pos = last.range.end().to_usize().min(bytes.len());
    while pos < bytes.len() && bytes[pos] != b'\n' {
        pos += 1;
    }
    if pos < bytes.len() {
        pos += 1;
    }
    while pos < bytes.len() {
        let mut line_end = pos;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let trimmed = source[pos..line_end].trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return line_index.line_index(TextSize::new(pos as u32)).get();
        }
        pos = (line_end + 1).min(bytes.len());
        if line_end == bytes.len() {
            break;
        }
    }
    line_index.line_index(range_start).get()
}

fn dotted_in(arena: &ScopeArena, scope: usize, expr: &ast::Expr) -> Option<String> {
    let (base, attrs) = dotted_chain(expr)?;
    let (origin, _) = arena.find(scope, base);
    let origin = origin?;
    if attrs.is_empty() {
        Some(origin)
    } else {
        Some(format!("{origin}.{}", attrs.join(".")))
    }
}

fn py_const_str_value(expr: &ast::Expr) -> Option<String> {
    match expr {
        ast::Expr::StringLiteral(sl) => Some(sl.value.to_str().to_string()),
        ast::Expr::BooleanLiteral(b) => Some(if b.value { "True" } else { "False" }.to_string()),
        ast::Expr::NoneLiteral(_) => Some("None".to_string()),
        ast::Expr::NumberLiteral(n) => Some(match &n.value {
            ast::Number::Int(i) => i.to_string(),
            ast::Number::Float(f) => f.to_string(),
            ast::Number::Complex { real, imag } => format!("({real}+{imag}j)"),
        }),
        _ => None,
    }
}

fn ev_fixture_name(f: &ast::StmtFunctionDef, arena: &ScopeArena, scope: usize) -> Option<String> {
    for deco in &f.decorator_list {
        let target = match &deco.expression {
            ast::Expr::Call(c) => &*c.func,
            other => other,
        };
        if !dotted_in(arena, scope, target)
            .is_some_and(|d| FIXTURE_DECORATORS.contains(&d.as_str()))
        {
            continue;
        }
        if let ast::Expr::Call(c) = &deco.expression {
            for kw in &c.arguments.keywords {
                if kw.arg.as_deref() == Some("name")
                    && let Some(val) = py_const_str_value(&kw.value)
                {
                    return Some(val);
                }
            }
        }
        return Some(f.name.to_string());
    }
    None
}

fn ev_literal_registration(f: &ast::StmtFunctionDef, arena: &ScopeArena, scope: usize) -> bool {
    for deco in &f.decorator_list {
        let ast::Expr::Call(c) = &deco.expression else {
            continue;
        };
        if !dotted_in(arena, scope, &c.func)
            .is_some_and(|d| FIXTURE_DECORATORS.contains(&d.as_str()))
        {
            continue;
        }
        if !c.arguments.args.is_empty() {
            return false;
        }
        for kw in &c.arguments.keywords {
            let Some(ref arg) = kw.arg else {
                return false;
            };
            if arg.as_str() == "name" && !matches!(&kw.value, ast::Expr::StringLiteral(_)) {
                return false;
            }
        }
    }
    true
}

fn ev_literal_names(expr: &ast::Expr) -> bool {
    match expr {
        ast::Expr::StringLiteral(_) => true,
        ast::Expr::List(l) => l
            .elts
            .iter()
            .all(|e| matches!(e, ast::Expr::StringLiteral(_))),
        ast::Expr::Tuple(t) => t
            .elts
            .iter()
            .all(|e| matches!(e, ast::Expr::StringLiteral(_))),
        _ => false,
    }
}

fn ev_parameters_known(f: &ast::StmtFunctionDef, arena: &ScopeArena, scope: usize) -> bool {
    for deco in &f.decorator_list {
        let ast::Expr::Call(c) = &deco.expression else {
            continue;
        };
        if dotted_in(arena, scope, &c.func).as_deref() != Some(PARAMETRIZE) {
            continue;
        }
        if c.arguments.keywords.iter().any(|k| k.arg.is_none()) {
            return false;
        }
        let indirect = c
            .arguments
            .keywords
            .iter()
            .find(|k| k.arg.as_deref() == Some("indirect"))
            .map(|k| &k.value);
        if matches!(indirect, Some(ast::Expr::BooleanLiteral(b)) if b.value) {
            continue;
        }
        if indirect.is_some()
            || c.arguments
                .args
                .first()
                .is_none_or(|a| !ev_literal_names(a))
        {
            return false;
        }
    }
    true
}

fn ev_requested_names(f: &ast::StmtFunctionDef, arena: &ScopeArena, scope: usize) -> Vec<String> {
    let mut params: Vec<String> = Vec::new();
    for p in f
        .parameters
        .posonlyargs
        .iter()
        .chain(f.parameters.args.iter())
        .chain(f.parameters.kwonlyargs.iter())
    {
        if p.default.is_none() {
            params.push(p.parameter.name.to_string());
        }
    }
    let mut excluded = FxHashSet::default();
    let mut injected = 0usize;
    for deco in &f.decorator_list {
        let ast::Expr::Call(c) = &deco.expression else {
            continue;
        };
        match dotted_in(arena, scope, &c.func).as_deref() {
            Some(PARAMETRIZE) => {
                if !c
                    .arguments
                    .keywords
                    .iter()
                    .any(|k| k.arg.as_deref() == Some("indirect"))
                    && let Some(first) = c.arguments.args.first()
                {
                    match first {
                        ast::Expr::StringLiteral(sl) => {
                            for part in sl.value.to_str().split(',') {
                                let trimmed = part.trim();
                                if !trimmed.is_empty() {
                                    excluded.insert(trimmed.to_string());
                                }
                            }
                        }
                        ast::Expr::List(l) => {
                            for e in &l.elts {
                                if let ast::Expr::StringLiteral(sl) = e {
                                    excluded.insert(sl.value.to_str().to_string());
                                }
                            }
                        }
                        ast::Expr::Tuple(t) => {
                            for e in &t.elts {
                                if let ast::Expr::StringLiteral(sl) = e {
                                    excluded.insert(sl.value.to_str().to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some("unittest.mock.patch")
                if c.arguments.args.len() < 2
                    && !c
                        .arguments
                        .keywords
                        .iter()
                        .any(|k| k.arg.as_deref() == Some("new")) =>
            {
                injected += 1;
            }
            Some("unittest.mock.patch.object")
                if c.arguments.args.len() < 3
                    && !c
                        .arguments
                        .keywords
                        .iter()
                        .any(|k| k.arg.as_deref() == Some("new")) =>
            {
                injected += 1;
            }
            _ => {}
        }
    }
    if matches!(params.first().map(|s| s.as_str()), Some("self" | "cls")) {
        params.remove(0);
    }
    let mut reqs: Vec<String> = params
        .into_iter()
        .skip(injected)
        .filter(|p| !excluded.contains(p))
        .collect();

    struct GetFixtureWalk<'a>(&'a mut Vec<String>);
    impl<'s, 'a> Visitor<'s> for GetFixtureWalk<'a> {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if let ast::Expr::Call(c) = e
                && let ast::Expr::Attribute(a) = &*c.func
                && a.attr.as_str() == "getfixturevalue"
                && let Some(ast::Expr::StringLiteral(sl)) = c.arguments.args.first()
            {
                self.0.push(sl.value.to_str().to_string());
            }
            walk_expr(self, e);
        }
    }
    let mut walker = GetFixtureWalk(&mut reqs);
    for deco in &f.decorator_list {
        walker.visit_expr(&deco.expression);
    }
    for p in f.parameters.iter() {
        if let Some(def) = p.default() {
            walker.visit_expr(def);
        }
        if let Some(ann) = p.annotation() {
            walker.visit_expr(ann);
        }
    }
    if let Some(ref ret) = f.returns {
        walker.visit_expr(ret);
    }
    walker.visit_body(&f.body);
    reqs
}

fn is_list_annotation(ann: Option<&ast::Expr>) -> bool {
    let Some(expr) = ann else {
        return false;
    };
    let base = match expr {
        ast::Expr::Subscript(s) => &*s.value,
        other => other,
    };
    matches!(base, ast::Expr::Name(n) if n.id.as_str() == "list")
}

fn input_list_appends(
    f: &ast::StmtFunctionDef,
    inner: &Scope,
    builtin_list: bool,
    line_index: &LineIndex,
) -> Vec<InputListAppend> {
    if !builtin_list
        || f.type_params
            .as_ref()
            .is_some_and(|tp| !tp.type_params.is_empty())
    {
        return Vec::new();
    }
    let mut parameters: FxHashSet<String> = f
        .parameters
        .posonlyargs
        .iter()
        .chain(f.parameters.args.iter())
        .chain(f.parameters.kwonlyargs.iter())
        .filter(|p| is_list_annotation(p.parameter.annotation.as_deref()))
        .map(|p| p.parameter.name.to_string())
        .filter(|name| !inner.shadowed.contains(name) && !inner.imports.contains_key(name))
        .collect();
    if parameters.is_empty() {
        return Vec::new();
    }

    struct AppendWalk<'a> {
        parameters: &'a mut FxHashSet<String>,
        calls: Vec<(usize, String)>,
        line_index: &'a LineIndex,
    }
    impl<'a> AppendWalk<'a> {
        fn visit_pat(&mut self, pat: &ast::Pattern) {
            match pat {
                ast::Pattern::MatchAs(p) => {
                    if let Some(ref inner) = p.pattern {
                        self.visit_pat(inner);
                    }
                    if let Some(ref name) = p.name {
                        self.parameters.remove(name.as_str());
                    }
                }
                ast::Pattern::MatchStar(p) => {
                    if let Some(ref name) = p.name {
                        self.parameters.remove(name.as_str());
                    }
                }
                ast::Pattern::MatchMapping(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                    if let Some(ref rest) = p.rest {
                        self.parameters.remove(rest.as_str());
                    }
                }
                ast::Pattern::MatchSequence(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                }
                ast::Pattern::MatchClass(p) => {
                    for inner in &p.arguments.patterns {
                        self.visit_pat(inner);
                    }
                    for kw in &p.arguments.keywords {
                        self.visit_pat(&kw.pattern);
                    }
                }
                ast::Pattern::MatchOr(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                }
                _ => {}
            }
        }
    }
    impl<'s, 'a> Visitor<'s> for AppendWalk<'a> {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            match stmt {
                ast::Stmt::FunctionDef(_) | ast::Stmt::ClassDef(_) => {}
                ast::Stmt::Match(m) => {
                    self.visit_expr(&m.subject);
                    for case in &m.cases {
                        self.visit_pat(&case.pattern);
                        if let Some(ref g) = case.guard {
                            self.visit_expr(g);
                        }
                        for s in &case.body {
                            self.visit_stmt(s);
                        }
                    }
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'s ast::Expr) {
            match expr {
                ast::Expr::Lambda(_)
                | ast::Expr::ListComp(_)
                | ast::Expr::SetComp(_)
                | ast::Expr::DictComp(_)
                | ast::Expr::Generator(_) => {}
                ast::Expr::Name(n)
                    if matches!(n.ctx, ast::ExprContext::Store | ast::ExprContext::Del) =>
                {
                    self.parameters.remove(n.id.as_str());
                }
                ast::Expr::Call(c) => {
                    if let ast::Expr::Attribute(a) = &*c.func
                        && a.attr.as_str() == "append"
                        && let ast::Expr::Name(n) = &*a.value
                    {
                        let line = self.line_index.line_index(c.range().start()).get();
                        self.calls.push((line, n.id.to_string()));
                    }
                    walk_expr(self, expr);
                }
                _ => walk_expr(self, expr),
            }
        }
    }

    let mut walker = AppendWalk {
        parameters: &mut parameters,
        calls: Vec::new(),
        line_index,
    };
    for stmt in &f.body {
        walker.visit_stmt(stmt);
    }
    let mut found: Vec<InputListAppend> = walker
        .calls
        .into_iter()
        .filter(|(_, name)| walker.parameters.contains(name))
        .map(|(line, parameter)| InputListAppend {
            line,
            function: f.name.to_string(),
            parameter,
        })
        .collect();
    found.sort_by_key(|item| item.line);
    found
}

fn has_star_import(suite: &[ast::Stmt]) -> bool {
    struct StarWalk(bool);
    impl<'s> Visitor<'s> for StarWalk {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            if self.0 {
                return;
            }
            if let ast::Stmt::ImportFrom(imp) = stmt
                && imp.names.iter().any(|a| a.name.as_str() == "*")
            {
                self.0 = true;
                return;
            }
            walk_stmt(self, stmt);
        }
    }
    let mut w = StarWalk(false);
    for s in suite {
        w.visit_stmt(s);
        if w.0 {
            break;
        }
    }
    w.0
}

fn unambiguous_function_lines(
    suite: &[ast::Stmt],
    source: &str,
    line_index: &LineIndex,
) -> FxHashSet<usize> {
    struct GlobalWalk<'a>(&'a mut FxHashMap<String, usize>);
    impl<'s, 'a> Visitor<'s> for GlobalWalk<'a> {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            if let ast::Stmt::Global(g) = stmt {
                for name in &g.names {
                    *self.0.entry(name.to_string()).or_insert(0) += 1;
                }
            }
            walk_stmt(self, stmt);
        }
    }

    struct ModWalk<'a> {
        source: &'a str,
        line_index: &'a LineIndex,
        counts: FxHashMap<String, usize>,
        functions: FxHashMap<String, usize>,
        dynamic: bool,
    }
    impl<'a> ModWalk<'a> {
        fn bump(&mut self, name: &str) {
            *self.counts.entry(name.to_string()).or_insert(0) += 1;
        }
        fn visit_pat(&mut self, pat: &ast::Pattern) {
            match pat {
                ast::Pattern::MatchAs(p) => {
                    if let Some(ref inner) = p.pattern {
                        self.visit_pat(inner);
                    }
                    if let Some(ref name) = p.name {
                        self.bump(name.as_str());
                    }
                }
                ast::Pattern::MatchStar(p) => {
                    if let Some(ref name) = p.name {
                        self.bump(name.as_str());
                    }
                }
                ast::Pattern::MatchMapping(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                    if let Some(ref rest) = p.rest {
                        self.bump(rest.as_str());
                    }
                }
                ast::Pattern::MatchSequence(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                }
                ast::Pattern::MatchClass(p) => {
                    for inner in &p.arguments.patterns {
                        self.visit_pat(inner);
                    }
                    for kw in &p.arguments.keywords {
                        self.visit_pat(&kw.pattern);
                    }
                }
                ast::Pattern::MatchOr(p) => {
                    for inner in &p.patterns {
                        self.visit_pat(inner);
                    }
                }
                _ => {}
            }
        }
    }
    impl<'s, 'a> Visitor<'s> for ModWalk<'a> {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            if self.dynamic {
                return;
            }
            match stmt {
                ast::Stmt::FunctionDef(f) => {
                    if f.name.as_str() == "__getattr__" {
                        self.dynamic = true;
                        return;
                    }
                    self.bump(f.name.as_str());
                    let mut gw = GlobalWalk(&mut self.counts);
                    gw.visit_body(&f.body);
                    let line = ev_header_line(
                        self.source,
                        self.line_index,
                        f.range.start(),
                        &f.decorator_list,
                    );
                    self.functions.insert(f.name.to_string(), line);
                }
                ast::Stmt::ClassDef(c) => {
                    self.bump(c.name.as_str());
                }
                ast::Stmt::Import(imp) => {
                    for a in &imp.names {
                        let raw = a.asname.as_deref().unwrap_or(a.name.as_str());
                        let head = raw.split('.').next().unwrap_or(raw);
                        self.bump(head);
                    }
                }
                ast::Stmt::ImportFrom(imp) => {
                    if imp.names.iter().any(|a| a.name.as_str() == "*") {
                        self.dynamic = true;
                        return;
                    }
                    for a in &imp.names {
                        let name = a.asname.as_deref().unwrap_or(a.name.as_str());
                        self.bump(name);
                    }
                }
                ast::Stmt::Try(t) => {
                    for s in &t.body {
                        self.visit_stmt(s);
                    }
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        if let Some(ref ty) = eh.type_ {
                            self.visit_expr(ty);
                        }
                        if let Some(ref name) = eh.name {
                            self.bump(name.as_str());
                        }
                        for s in &eh.body {
                            self.visit_stmt(s);
                        }
                    }
                    for s in &t.orelse {
                        self.visit_stmt(s);
                    }
                    for s in &t.finalbody {
                        self.visit_stmt(s);
                    }
                }
                ast::Stmt::Match(m) => {
                    self.visit_expr(&m.subject);
                    for case in &m.cases {
                        self.visit_pat(&case.pattern);
                        if let Some(ref g) = case.guard {
                            self.visit_expr(g);
                        }
                        for s in &case.body {
                            self.visit_stmt(s);
                        }
                    }
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'s ast::Expr) {
            if self.dynamic {
                return;
            }
            match expr {
                ast::Expr::Lambda(_) => {}
                ast::Expr::Call(c) => {
                    if let ast::Expr::Name(n) = &*c.func
                        && n.id.as_str() == "globals"
                    {
                        self.dynamic = true;
                        return;
                    }
                    walk_expr(self, expr);
                }
                ast::Expr::Name(n)
                    if matches!(n.ctx, ast::ExprContext::Store | ast::ExprContext::Del) =>
                {
                    self.bump(n.id.as_str());
                }
                _ => walk_expr(self, expr),
            }
        }
    }

    let mut w = ModWalk {
        source,
        line_index,
        counts: FxHashMap::default(),
        functions: FxHashMap::default(),
        dynamic: false,
    };
    for s in suite {
        w.visit_stmt(s);
        if w.dynamic {
            return FxHashSet::default();
        }
    }
    w.functions
        .into_iter()
        .filter(|(name, _)| w.counts.get(name).copied() == Some(1))
        .map(|(_, line)| line)
        .collect()
}

fn extract_ev_file(path: &str, source: &str) -> EvFileData {
    let Ok(parsed) = parse_module(source) else {
        return EvFileData::default();
    };
    let line_index = LineIndex::from_source_text(source);
    let suite = parsed.suite();
    let walrus = source.contains(":=");
    let package: Vec<String> = match path.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').map(|s| s.to_string()).collect(),
        None => Vec::new(),
    };
    let empty_aliases = FxHashMap::default();
    let mut arena = ScopeArena::new(&empty_aliases);
    let root_scope = arena.push(None, false);
    let pkg_refs: Vec<&str> = package.iter().map(|s| s.as_str()).collect();
    arena.collect_scope(root_scope, suite, &pkg_refs, walrus);
    let star_import = has_star_import(suite);
    let builtin_list = !star_import && arena.find(root_scope, "list") == (None, false);
    let unambiguous_lines = unambiguous_function_lines(suite, source, &line_index);
    let test_file = is_test_file(path);

    struct EvWalker<'a> {
        source: &'a str,
        line_index: &'a LineIndex,
        package: &'a [String],
        walrus: bool,
        builtin_list: bool,
        unambiguous_lines: &'a FxHashSet<usize>,
        test_file: bool,
        arena: ScopeArena,
        scope: usize,
        fn_depth: usize,
        requester_line: usize,
        data: EvFileData,
    }
    impl<'a> EvWalker<'a> {
        fn visit_call_expr(&mut self, c: &ast::ExprCall, is_deco: bool) {
            let callee = dotted_in(&self.arena, self.scope, &c.func);
            if callee.as_deref() == Some("pytest.mark.usefixtures") {
                for a in &c.arguments.args {
                    if let ast::Expr::StringLiteral(sl) = a {
                        self.data.requests.push(EvFixtureRequest {
                            name: sl.value.to_str().to_string(),
                            requester_line: self.requester_line,
                            form: if is_deco { "usefixtures" } else { "call" },
                        });
                    }
                }
            } else if let ast::Expr::Attribute(a) = &*c.func
                && a.attr.as_str() == "getfixturevalue"
                && let Some(ast::Expr::StringLiteral(sl)) = c.arguments.args.first()
            {
                self.data.requests.push(EvFixtureRequest {
                    name: sl.value.to_str().to_string(),
                    requester_line: self.requester_line,
                    form: "lookup",
                });
            }
            self.visit_expr(&c.func);
            for a in &c.arguments.args {
                self.visit_expr(a);
            }
            for kw in &c.arguments.keywords {
                self.visit_expr(&kw.value);
            }
        }
    }
    impl<'s, 'a> Visitor<'s> for EvWalker<'a> {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            match stmt {
                ast::Stmt::FunctionDef(f) => {
                    let line = ev_header_line(
                        self.source,
                        self.line_index,
                        f.range.start(),
                        &f.decorator_list,
                    );
                    let prev_req = self.requester_line;
                    self.requester_line = line;
                    for d in &f.decorator_list {
                        if let ast::Expr::Call(c) = &d.expression {
                            self.visit_call_expr(c, true);
                        } else {
                            self.visit_expr(&d.expression);
                        }
                    }
                    for def in f.parameters.iter().filter_map(|p| p.default()) {
                        self.visit_expr(def);
                    }
                    let outer = self.scope;
                    let tps = f
                        .type_params
                        .as_ref()
                        .map(|tp| tp.type_params.as_slice())
                        .unwrap_or(&[]);
                    let ann_scope = self.arena.annotation_scope(outer, tps);
                    self.scope = ann_scope;
                    for p in f.parameters.iter() {
                        if let Some(ann) = p.annotation() {
                            self.visit_expr(ann);
                        }
                    }
                    if let Some(ref ret) = f.returns {
                        self.visit_expr(ret);
                    }
                    self.scope = outer;

                    let is_top = self.fn_depth == 0;
                    let registered = ev_fixture_name(f, &self.arena, outer);
                    let is_test = self.test_file && is_top && f.name.starts_with("test");
                    if registered.is_some() || is_test {
                        let module_owned = self.unambiguous_lines.contains(&line)
                            && ev_literal_registration(f, &self.arena, outer);
                        let parameters_known = ev_parameters_known(f, &self.arena, outer);
                        let reqs = ev_requested_names(f, &self.arena, outer);
                        for req_name in reqs {
                            self.data.requests.push(EvFixtureRequest {
                                name: req_name,
                                requester_line: line,
                                form: "parameter",
                            });
                        }
                        self.data.functions.push(EvFixtureFunction {
                            name: f.name.to_string(),
                            line,
                            registered,
                            module_owned,
                            parameters_known,
                        });
                    }

                    let cp = self.arena.closure_parent(ann_scope);
                    let inner = self.arena.push(cp, false);
                    for p in f
                        .parameters
                        .posonlyargs
                        .iter()
                        .chain(f.parameters.args.iter())
                        .chain(f.parameters.kwonlyargs.iter())
                    {
                        self.arena.scopes[inner].parameters.insert(
                            p.parameter.name.to_string(),
                            p.parameter.annotation.as_deref().cloned(),
                        );
                    }
                    let pkg_refs: Vec<&str> = self.package.iter().map(|s| s.as_str()).collect();
                    self.arena
                        .collect_scope(inner, &f.body, &pkg_refs, self.walrus);
                    if self.fn_depth == 0 && self.arena.scopes[outer].parent.is_none() {
                        self.data.input_appends.extend(input_list_appends(
                            f,
                            &self.arena.scopes[inner],
                            self.builtin_list,
                            self.line_index,
                        ));
                    }
                    for pname in parameter_names(&f.parameters) {
                        self.arena.scopes[inner].shadowed.insert(pname);
                    }
                    self.fn_depth += 1;
                    self.scope = inner;
                    for s in &f.body {
                        self.visit_stmt(s);
                    }
                    self.scope = outer;
                    self.fn_depth -= 1;
                    self.requester_line = prev_req;
                }
                ast::Stmt::ClassDef(c) => {
                    let prev_req = self.requester_line;
                    self.requester_line = 0;
                    let outer = self.scope;
                    for d in &c.decorator_list {
                        self.visit_expr(&d.expression);
                    }
                    let tps = c
                        .type_params
                        .as_ref()
                        .map(|tp| tp.type_params.as_slice())
                        .unwrap_or(&[]);
                    let ann_scope = self.arena.annotation_scope(outer, tps);
                    self.scope = ann_scope;
                    if let Some(ref args) = c.arguments {
                        for a in &args.args {
                            self.visit_expr(a);
                        }
                        for kw in &args.keywords {
                            self.visit_expr(&kw.value);
                        }
                    }
                    let cls_scope = self.arena.push(Some(outer), true);
                    let pkg_refs: Vec<&str> = self.package.iter().map(|s| s.as_str()).collect();
                    self.arena
                        .collect_scope(cls_scope, &c.body, &pkg_refs, self.walrus);
                    self.scope = cls_scope;
                    for s in &c.body {
                        self.visit_stmt(s);
                    }
                    self.scope = outer;
                    self.requester_line = prev_req;
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'s ast::Expr) {
            if let ast::Expr::Call(c) = expr {
                self.visit_call_expr(c, false);
            } else {
                walk_expr(self, expr);
            }
        }
    }

    let mut walker = EvWalker {
        source,
        line_index: &line_index,
        package: &package,
        walrus,
        builtin_list,
        unambiguous_lines: &unambiguous_lines,
        test_file,
        arena,
        scope: root_scope,
        fn_depth: 0,
        requester_line: 0,
        data: EvFileData::default(),
    };
    for s in suite {
        walker.visit_stmt(s);
    }
    walker.data
}

struct EvFixtureIndex<'a, 'u> {
    modules: &'a PythonModules<'u>,
    defined: FxHashMap<String, BTreeSet<String>>,
    plugins: FxHashMap<String, Vec<String>>,
    plugin_cache: RefCell<FxHashMap<String, Vec<String>>>,
}

impl<'a, 'u> EvFixtureIndex<'a, 'u> {
    fn plugin_files(&self, path: &str, seen: Option<&mut FxHashSet<String>>) -> Vec<String> {
        if seen.is_none()
            && let Some(hit) = self.plugin_cache.borrow().get(path)
        {
            return hit.clone();
        }
        let is_top = seen.is_none();
        let mut local_seen = FxHashSet::default();
        let active = seen.unwrap_or(&mut local_seen);
        let mut found = Vec::new();
        if let Some(list) = self.plugins.get(path) {
            for dotted in list {
                if let Some(file) = self
                    .modules
                    .resolve_module_root(dotted)
                    .and_then(|m| m.file)
                    && active.insert(file.clone())
                {
                    found.push(file.clone());
                    found.extend(self.plugin_files(&file, Some(active)));
                }
            }
        }
        if is_top {
            self.plugin_cache
                .borrow_mut()
                .insert(path.to_string(), found.clone());
        }
        found
    }

    fn candidates(&self, name: &str, test_path: &str) -> (Vec<String>, FxHashSet<String>) {
        let mut visible = vec![test_path.to_string()];
        let mut dir = parent_of(test_path);
        loop {
            let conftest = if dir.is_empty() {
                "conftest.py".to_string()
            } else {
                format!("{dir}/conftest.py")
            };
            if conftest != test_path && self.defined.contains_key(&conftest) {
                visible.push(conftest);
            }
            if dir.is_empty() {
                break;
            }
            dir = parent_of(dir);
        }
        let mut providers: Vec<String> = visible
            .iter()
            .filter(|p| {
                self.defined
                    .get(p.as_str())
                    .is_some_and(|s| s.contains(name))
            })
            .cloned()
            .collect();
        let mut seen_plugins = FxHashSet::default();
        let mut plugins: Vec<String> = Vec::new();
        for p in &visible {
            for plug in self.plugin_files(p, None) {
                if !visible.contains(&plug)
                    && self
                        .defined
                        .get(plug.as_str())
                        .is_some_and(|s| s.contains(name))
                    && seen_plugins.insert(plug.clone())
                {
                    plugins.push(plug);
                }
            }
        }
        let ambiguous = if plugins.len() > 1 {
            plugins.iter().cloned().collect()
        } else {
            FxHashSet::default()
        };
        providers.extend(plugins);
        (providers, ambiguous)
    }
}

struct EvCache<'a> {
    analysis: &'a Analysis,
    universe: &'a Universe,
    cache: RefCell<FxHashMap<String, EvFileData>>,
}

impl<'a> EvCache<'a> {
    fn get(&self, path: &str) -> EvFileData {
        if let Some(hit) = self.cache.borrow().get(path) {
            return hit.clone();
        }
        let owned;
        let text = if let Some(t) = self.analysis.py_texts.get(path) {
            t.as_str()
        } else if let Ok(t) = self.universe.load_text(path) {
            owned = t;
            owned.as_str()
        } else {
            ""
        };
        let data = extract_ev_file(path, text);
        self.cache
            .borrow_mut()
            .insert(path.to_string(), data.clone());
        data
    }
}

struct DisplayResult {
    lines: Vec<String>,
    remaining: usize,
    truncated: bool,
}

fn render_trail(trail: &[String], result: &str) -> String {
    format!("    {}: {result}", trail.join(" -> "))
}

fn request_problem(
    req: &EvFixtureRequest,
    func: Option<&EvFixtureFunction>,
    active: &[(String, EvFixtureFunction)],
) -> Option<&'static str> {
    if matches!(req.form, "lookup" | "call") {
        return Some("unknown receiver/execution; not a required fixture request");
    }
    if req.form == "usefixtures" && !active.is_empty() {
        return Some("marker on fixture definition; not a required request");
    }
    if req.form == "parameter" && func.is_some_and(|f| !f.parameters_known) {
        return Some("unknown parametrization: names or indirect mode not resolved");
    }
    None
}

fn resolve_definition(
    index: &EvFixtureIndex<'_, '_>,
    ev_cache: &EvCache<'_>,
    test_path: &str,
    req: &EvFixtureRequest,
    active: &[(String, EvFixtureFunction)],
) -> Result<(String, EvFixtureFunction), String> {
    let (candidates, ambiguous) = index.candidates(&req.name, test_path);
    let depth = active
        .iter()
        .filter(|(_, f)| f.registered.as_deref() == Some(req.name.as_str()))
        .count();
    if depth >= candidates.len() {
        return Err("unresolved fixture or exhausted same-name override chain".to_string());
    }
    let path = &candidates[depth];
    if ambiguous.contains(path.as_str()) {
        return Err("unknown plugin registration order".to_string());
    }
    let data = ev_cache.get(path);
    let defs: Vec<EvFixtureFunction> = data
        .functions
        .into_iter()
        .filter(|f| f.registered.as_deref() == Some(req.name.as_str()))
        .collect();
    if defs.len() != 1 || !defs[0].module_owned {
        return Err(format!("unknown definition ownership in {path}"));
    }
    Ok((path.clone(), defs.into_iter().next().unwrap()))
}

fn request_lines(
    index: &EvFixtureIndex<'_, '_>,
    ev_cache: &EvCache<'_>,
    test_path: &str,
    req: &EvFixtureRequest,
    active: &[(String, EvFixtureFunction)],
    trail: &[String],
    mut remaining: usize,
) -> DisplayResult {
    if remaining == 0 {
        return DisplayResult {
            lines: Vec::new(),
            remaining: 0,
            truncated: true,
        };
    }
    remaining -= 1;
    let mut next_trail = trail.to_vec();
    next_trail.push(format!("{} [{}]", req.name, req.form));

    let requester_owned;
    let requester_opt: Option<&EvFixtureFunction> = if let Some((_, f)) = active.last() {
        Some(f)
    } else {
        let data = ev_cache.get(test_path);
        requester_owned = data
            .functions
            .into_iter()
            .find(|f| f.line == req.requester_line);
        requester_owned.as_ref()
    };
    if let Some(problem) = request_problem(req, requester_opt, active) {
        return DisplayResult {
            lines: vec![render_trail(&next_trail, problem)],
            remaining,
            truncated: false,
        };
    }
    let (def_path, def_fn) = match resolve_definition(index, ev_cache, test_path, req, active) {
        Ok(found) => found,
        Err(msg) => {
            return DisplayResult {
                lines: vec![render_trail(&next_trail, &msg)],
                remaining,
                truncated: false,
            };
        }
    };
    next_trail.push(format!("{def_path}:{} {}", def_fn.line, def_fn.name));
    if active
        .iter()
        .any(|(p, f)| p == &def_path && f.line == def_fn.line)
    {
        return DisplayResult {
            lines: vec![render_trail(
                &next_trail,
                "recursive definition; execution unknown",
            )],
            remaining,
            truncated: false,
        };
    }
    if active.len() >= 32 {
        return DisplayResult {
            lines: vec![render_trail(
                &next_trail,
                "display depth limit reached; remaining requests unknown",
            )],
            remaining,
            truncated: false,
        };
    }
    let def_data = ev_cache.get(&def_path);
    let children: Vec<EvFixtureRequest> = def_data
        .requests
        .into_iter()
        .filter(|r| r.requester_line == def_fn.line)
        .collect();
    if children.is_empty() {
        return DisplayResult {
            lines: vec![render_trail(
                &next_trail,
                "resolved explicit chain; implicit requests unknown",
            )],
            remaining,
            truncated: false,
        };
    }
    let mut next_active = active.to_vec();
    next_active.push((def_path, def_fn));
    let mut lines = Vec::new();
    for child in &children {
        let res = request_lines(
            index,
            ev_cache,
            test_path,
            child,
            &next_active,
            &next_trail,
            remaining,
        );
        lines.extend(res.lines);
        remaining = res.remaining;
        if res.truncated {
            return DisplayResult {
                lines,
                remaining,
                truncated: true,
            };
        }
    }
    DisplayResult {
        lines,
        remaining,
        truncated: false,
    }
}

fn python_evidence(
    universe: &Universe,
    analysis: &Analysis,
    node: &str,
) -> Result<Vec<String>, String> {
    let selected: Vec<&str> = analysis
        .scans
        .keys()
        .filter(|p| inside_node(p, node) && p.ends_with(".py"))
        .map(|s| s.as_str())
        .collect();
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let modules = PythonModules::build(universe)?;
    let ev_cache = EvCache {
        analysis,
        universe,
        cache: RefCell::new(FxHashMap::default()),
    };

    let mut lines = vec![
        "Python source evidence (non-gating; no runtime execution or semantic purity proof):"
            .to_string(),
        "  input list observations cover direct append on builtin-list annotations with no local rebinding observed;"
            .to_string(),
        "  aliases, fields, nested scopes and other mutations are not resolved; absence is not a no-mutation proof."
            .to_string(),
    ];
    for &path in &selected {
        let data = ev_cache.get(path);
        for item in &data.input_appends {
            lines.push(format!(
                "  {path}:{} {}: {}.append(...) on a list-annotated parameter (syntax; runtime type/execution unknown)",
                item.line, item.function, item.parameter
            ));
        }
    }

    let mut defined: FxHashMap<String, BTreeSet<String>> = FxHashMap::default();
    let mut plugins: FxHashMap<String, Vec<String>> = FxHashMap::default();
    for (path, scan) in &analysis.scans {
        if let Some(ref py) = scan.python {
            let mut defs = py.fixtures.defs.clone();
            defs.extend(py.imported.iter().cloned());
            defined.insert(path.clone(), defs);
            plugins.insert(
                path.clone(),
                py.fixtures.plugins.iter().map(|(n, _)| n.clone()).collect(),
            );
        }
    }
    let index = EvFixtureIndex {
        modules: &modules,
        defined,
        plugins,
        plugin_cache: RefCell::new(FxHashMap::default()),
    };

    lines.push(
        "  fixture request chains (declared syntax; resolved in the consuming test context):"
            .to_string(),
    );
    lines.push(
        "  class/nested requesters, autouse, module marks, imported fixture aliases and dynamic names"
            .to_string(),
    );
    lines.push(
        "  are not fully resolved; these chains are not a complete resource or static-admission assessment."
            .to_string(),
    );
    for &path in &selected {
        let data = ev_cache.get(path);
        for function in &data.functions {
            if function.registered.is_some() {
                continue;
            }
            let label = format!("{path}:{} {}", function.line, function.name);
            if !function.module_owned {
                lines.push(format!(
                    "    {label}: unknown requester ownership (scope or module binding)"
                ));
                continue;
            }
            let roots: Vec<&EvFixtureRequest> = data
                .requests
                .iter()
                .filter(|r| r.requester_line == function.line)
                .collect();
            if roots.is_empty() {
                lines.push(format!(
                    "    {label}: no explicit requests observed (implicit requests unknown)"
                ));
                continue;
            }
            let mut remaining = 64usize;
            let trail = vec![label.clone()];
            for req in roots {
                let res = request_lines(&index, &ev_cache, path, req, &[], &trail, remaining);
                lines.extend(res.lines);
                remaining = res.remaining;
                if res.truncated {
                    lines.push(format!(
                        "    {label}: display limit reached; additional request paths unknown"
                    ));
                    break;
                }
            }
        }
    }
    Ok(lines)
}

/// Returns Ok(stdout_text) for `meizel explain <node>`.
pub fn run_explain(universe: &Universe, node: &str) -> Result<String, String> {
    let analysis = analyze(universe, None)?;
    if !universe.files.contains(node) && !universe.dirs.contains(node) {
        let label = if node.is_empty() { "." } else { node };
        return Err(format!("{label}: not a tracked file or directory"));
    }
    let is_dir = universe.dirs.contains(node);
    let mut uses: Vec<&Fact> = Vec::new();
    let mut used_by: Vec<&Fact> = Vec::new();
    for f in &analysis.facts {
        let src_in = inside_node(&f.src, node);
        let dst_in = inside_node(&f.dst, node);
        if src_in != dst_in {
            if src_in {
                uses.push(f);
            } else {
                used_by.push(f);
            }
        }
    }
    let label = if node.is_empty() { "." } else { node };
    let mut lines = vec![format!(
        "{label} ({})",
        if is_dir { "directory" } else { "file" }
    )];
    if !node.is_empty() {
        lines.extend(local_graph_lines(&analysis, node));
    }
    if is_dir {
        lines.extend(directory_lines(&analysis, node));
    }
    lines.push(format!("uses ({} fact edges):", uses.len()));
    lines.extend(group_facts(&uses, true));
    lines.push(format!("used by ({} fact edges):", used_by.len()));
    lines.extend(group_facts(&used_by, false));
    if analysis.enabled.iter().any(|l| l == "python") {
        lines.extend(python_evidence(universe, &analysis, node)?);
    }
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// impacted
// ---------------------------------------------------------------------------

fn normalize_py_paths(targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .map(|raw| {
            let s = raw.replace('\\', "/");
            let s = s.strip_prefix("./").unwrap_or(&s);
            s.trim_matches('/').to_string()
        })
        .filter(|s| s.ends_with(".py"))
        .collect()
}

fn synthetic_universe_with_deleted(base: &Universe, deleted: &[String]) -> Universe {
    let mut files_sorted = base.files_sorted.clone();
    files_sorted.extend(deleted.iter().cloned());
    files_sorted.sort();
    files_sorted.dedup();
    let files: FxHashSet<String> = files_sorted.iter().cloned().collect();
    let mut children_sets: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
    children_sets.entry(String::new()).or_default();
    for path in &files_sorted {
        let parts: Vec<&str> = path.split('/').collect();
        for depth in 0..parts.len() {
            let directory = parts[..depth].join("/");
            let name = parts[depth];
            if depth == parts.len() - 1 && name == MANIFEST {
                continue;
            }
            children_sets
                .entry(directory)
                .or_default()
                .insert(name.to_string());
            if depth < parts.len() - 1 {
                children_sets.entry(parts[..=depth].join("/")).or_default();
            }
        }
    }
    let dirs: FxHashSet<String> = children_sets.keys().cloned().collect();
    let mut children: FxHashMap<String, Vec<String>> = FxHashMap::default();
    for (dir, set) in children_sets {
        let mut v: Vec<String> = set.into_iter().collect();
        v.sort();
        children.insert(dir, v);
    }
    Universe {
        root: base.root.clone(),
        files,
        files_sorted,
        dirs,
        children,
        manifest_dirs: base.manifest_dirs.clone(),
        raw_ls_files: base.raw_ls_files.clone(),
    }
}

fn extract_python_deps(modules: &PythonModules<'_>, path: &str) -> Option<Vec<String>> {
    let text = modules.universe.load_text(path).ok()?;
    let parsed = parse_module(&text).ok()?;
    let view = modules.context(path);
    let package: Vec<&str> = match path.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').collect(),
        None => Vec::new(),
    };
    let mut targets: FxHashSet<String> = FxHashSet::default();
    let mut bound: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();

    struct ImportCollector<'a, 'm, 'u> {
        view: &'a crate::py_resolve::ModuleContext<'m, 'u>,
        package: &'a [&'a str],
        targets: &'a mut FxHashSet<String>,
        bound: &'a mut FxHashMap<String, FxHashSet<String>>,
    }
    impl<'s, 'a, 'm, 'u> Visitor<'s> for ImportCollector<'a, 'm, 'u> {
        fn visit_stmt(&mut self, stmt: &'s ast::Stmt) {
            match stmt {
                ast::Stmt::Import(imp) => {
                    for alias in &imp.names {
                        let name = alias.name.as_str();
                        if !self.view.is_first_party_name(name) {
                            continue;
                        }
                        if let Some(m) = self.view.resolve_module(name)
                            && let Some(file) = m.file
                        {
                            self.targets.insert(file);
                        }
                        if let Some(ref asname) = alias.asname {
                            self.bound
                                .entry(asname.to_string())
                                .or_default()
                                .insert(self.view.canonical_name(name));
                        } else {
                            let head = name.split('.').next().unwrap_or(name);
                            self.bound
                                .entry(head.to_string())
                                .or_default()
                                .insert(self.view.canonical_name(head));
                            if let Some(hm) = self.view.resolve_module(head)
                                && let Some(file) = hm.file
                            {
                                self.targets.insert(file);
                            }
                        }
                    }
                }
                ast::Stmt::ImportFrom(imp) => {
                    let Some(base) = absolute_base(imp, self.package) else {
                        return;
                    };
                    if imp.level == 0 && !self.view.is_first_party_name(&base) {
                        return;
                    }
                    let owner = if base.is_empty() {
                        None
                    } else {
                        self.view.resolve_module(&base)
                    };
                    for alias in &imp.names {
                        let name = alias.name.as_str();
                        if name != "*" {
                            let candidate = if base.is_empty() {
                                name.to_string()
                            } else {
                                format!("{base}.{name}")
                            };
                            let local = alias.asname.as_deref().unwrap_or(name);
                            self.bound
                                .entry(local.to_string())
                                .or_default()
                                .insert(self.view.canonical_name(&candidate));
                            if let Some(sub) = self.view.resolve_module(&candidate) {
                                if let Some(file) = sub.file {
                                    self.targets.insert(file);
                                }
                                continue;
                            }
                        }
                        if let Some(ref ow) = owner
                            && let Some(ref file) = ow.file
                        {
                            self.targets.insert(file.clone());
                        }
                    }
                }
                _ => walk_stmt(self, stmt),
            }
        }
    }

    let mut imp_walk = ImportCollector {
        view: &view,
        package: &package,
        targets: &mut targets,
        bound: &mut bound,
    };
    imp_walk.visit_body(parsed.suite());

    if !bound.is_empty() {
        struct AttrCollector<'a, 'm, 'u> {
            view: &'a crate::py_resolve::ModuleContext<'m, 'u>,
            bound: &'a FxHashMap<String, FxHashSet<String>>,
            targets: &'a mut FxHashSet<String>,
            is_attr_value: bool,
        }
        impl<'a, 'm, 'u> AttrCollector<'a, 'm, 'u> {
            fn walk_module_attrs(&mut self, origin: &str, attrs: &[&str]) {
                if !self.view.is_first_party_name(origin) {
                    return;
                }
                let mut module = self.view.resolve_module(origin);
                let mut current = origin.to_string();
                for attr in attrs {
                    let Some(cur_mod) = module else {
                        return;
                    };
                    let next_name = format!("{current}.{attr}");
                    let Some(deeper) = self.view.resolve_module(&next_name) else {
                        if let Some(file) = cur_mod.file {
                            self.targets.insert(file);
                        }
                        return;
                    };
                    current = next_name;
                    if let Some(ref file) = deeper.file {
                        self.targets.insert(file.clone());
                    }
                    module = Some(deeper);
                }
            }
        }
        impl<'s, 'a, 'm, 'u> Visitor<'s> for AttrCollector<'a, 'm, 'u> {
            fn visit_expr(&mut self, expr: &'s ast::Expr) {
                if let ast::Expr::Attribute(a) = expr {
                    let was_attr_value = self.is_attr_value;
                    if !was_attr_value
                        && let Some((base_name, attrs)) = dotted_chain(expr)
                        && let Some(origins) = self.bound.get(base_name)
                    {
                        for origin in origins {
                            self.walk_module_attrs(origin, &attrs);
                        }
                    }
                    self.is_attr_value = true;
                    self.visit_expr(&a.value);
                    self.is_attr_value = was_attr_value;
                } else {
                    let prev = self.is_attr_value;
                    self.is_attr_value = false;
                    walk_expr(self, expr);
                    self.is_attr_value = prev;
                }
            }
        }
        let mut attr_walk = AttrCollector {
            view: &view,
            bound: &bound,
            targets: &mut targets,
            is_attr_value: false,
        };
        attr_walk.visit_body(parsed.suite());
    }

    targets.remove(path);
    let mut out: Vec<String> = targets.into_iter().collect();
    out.sort();
    Some(out)
}

fn add_ancestor_inits(
    path: &str,
    src: &str,
    existing: &FxHashSet<String>,
    reverse: &mut FxHashMap<String, FxHashSet<String>>,
) {
    let mut dir = parent_of(path);
    while !dir.is_empty() {
        let init = format!("{dir}/__init__.py");
        if existing.contains(&init) && init != src {
            reverse.entry(init).or_default().insert(src.to_string());
        }
        dir = parent_of(dir);
    }
}

/// Returns Ok(sorted_paths) for `meizel impacted [paths...]`.
pub fn run_impacted(universe: &Universe, targets: &[String]) -> Result<Vec<String>, String> {
    let (policy, _) = load_policy(universe);
    let enabled = policy.enabled_languages()?;
    if !enabled.iter().any(|l| l == "python") {
        return Ok(Vec::new());
    }
    let py_changed = normalize_py_paths(targets);
    if py_changed.is_empty() {
        return Ok(Vec::new());
    }
    let reverse = python_reverse_edges(universe, &py_changed)?;
    let existing = &universe.files;
    let mut reached: FxHashSet<String> = py_changed.iter().cloned().collect();
    let mut frontier: FxHashSet<String> = py_changed.into_iter().collect();
    while !frontier.is_empty() {
        let mut next: FxHashSet<String> = FxHashSet::default();
        for item in &frontier {
            if let Some(preds) = reverse.get(item) {
                for p in preds {
                    if !reached.contains(p) {
                        next.insert(p.clone());
                    }
                }
            }
        }
        reached.extend(next.iter().cloned());
        frontier = next;
    }

    let mut out: Vec<String> = reached
        .into_iter()
        .filter(|p| p.ends_with(".py") && existing.contains(p))
        .collect();
    out.sort();
    Ok(out)
}

/// Reverse file edges retain deleted import names supplied by the changed-path set.
pub(crate) fn python_reverse_edges(
    universe: &Universe,
    changed_paths: &[String],
) -> Result<FxHashMap<String, FxHashSet<String>>, String> {
    let py_changed = normalize_py_paths(changed_paths);
    let existing: FxHashSet<String> = universe
        .files_sorted
        .iter()
        .filter(|p| p.ends_with(".py"))
        .cloned()
        .collect();
    if existing.is_empty() {
        return Ok(FxHashMap::default());
    }
    let mut deleted: Vec<String> = py_changed
        .iter()
        .filter(|p| !universe.files.contains(p.as_str()))
        .cloned()
        .collect();
    deleted.sort();
    deleted.dedup();

    let synthetic;
    let lookup_universe = if deleted.is_empty() {
        universe
    } else {
        synthetic = synthetic_universe_with_deleted(universe, &deleted);
        &synthetic
    };
    let lookup = PythonModules::build(lookup_universe)?;
    let python_files: Vec<&String> = universe
        .files_sorted
        .iter()
        .filter(|p| p.ends_with(".py"))
        .collect();

    let pairs: Vec<Option<(String, Vec<String>)>> = python_files
        .par_iter()
        .map(|path| extract_python_deps(&lookup, path).map(|deps| ((*path).clone(), deps)))
        .collect();

    let mut reverse: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
    for entry in pairs {
        let Some((src, deps)) = entry else {
            return Err(
                "cannot compute impacted Python files: a tracked Python file could not be read or parsed"
                    .to_string(),
            );
        };
        add_ancestor_inits(&src, &src, &existing, &mut reverse);
        for dst in deps {
            reverse.entry(dst.clone()).or_default().insert(src.clone());
            add_ancestor_inits(&dst, &src, &existing, &mut reverse);
        }
    }

    Ok(reverse)
}

// ---------------------------------------------------------------------------
// reachability
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct IslandClusterJson {
    files: Vec<String>,
    is_test_preserved: bool,
    test_importers: Vec<String>,
}

#[derive(Serialize)]
struct ReachDiagJson {
    path: String,
    line: usize,
    code: String,
    message: String,
    hints: Vec<String>,
}

#[derive(Serialize)]
struct ReachReportJson {
    roots: Vec<String>,
    reachable_count: usize,
    reachable_production: Vec<String>,
    disconnected_islands: Vec<String>,
    fake_test_islands: Vec<String>,
    clusters: Vec<IslandClusterJson>,
    diagnostics: Vec<ReachDiagJson>,
}

fn ancestor_inits(path: &str, tracked_inits: &FxHashSet<String>) -> Vec<String> {
    let mut inits = Vec::new();
    let mut d = parent_of(path);
    while !d.is_empty() {
        let init = format!("{d}/__init__.py");
        if tracked_inits.contains(&init) {
            inits.push(init);
        }
        d = parent_of(d);
    }
    inits
}

fn bfs_reachable<'a>(
    seeds: impl IntoIterator<Item = &'a str>,
    forward: &FxHashMap<String, FxHashSet<String>>,
    tracked_inits: &FxHashSet<String>,
) -> FxHashSet<String> {
    let mut reachable: FxHashSet<String> = FxHashSet::default();
    let mut queue: VecDeque<String> = VecDeque::new();
    let enqueue = |node: &str, reachable: &mut FxHashSet<String>, queue: &mut VecDeque<String>| {
        if reachable.insert(node.to_string()) {
            queue.push_back(node.to_string());
            for init in ancestor_inits(node, tracked_inits) {
                if reachable.insert(init.clone()) {
                    queue.push_back(init);
                }
            }
        }
    };
    for seed in seeds {
        enqueue(seed, &mut reachable, &mut queue);
    }
    while let Some(curr) = queue.pop_front() {
        if let Some(nexts) = forward.get(&curr) {
            for nxt in nexts {
                enqueue(nxt, &mut reachable, &mut queue);
            }
        }
    }
    reachable
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel reachability`.
pub fn run_reachability(
    universe: &Universe,
    opts: &ReachabilityOpts,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let analysis = analyze(universe, None)?;
    let test_re = Regex::new(
        r"(^|/)tests?/|(?:^|/)test_[^/]+\.py$|conftest\.py$|_test\.py$|\.(test|spec)\.(ts|tsx|mts|cts)$|-mock\.(ts|tsx|mts|cts)$",
    )
    .unwrap();
    let is_test = |p: &str| test_re.is_match(p);

    let tracked_inits: FxHashSet<String> = universe
        .files
        .iter()
        .filter(|p| PACKAGE_INITS.contains(&basename(p)))
        .cloned()
        .collect();

    let root_manifest = analysis.manifests.get("");
    let prod_packages: FxHashSet<&str> = root_manifest
        .map(|m| {
            DEFAULT_PROD_ROLES
                .iter()
                .flat_map(|r| m.roles.get(*r).into_iter().flatten().map(|s| s.as_str()))
                .collect()
        })
        .unwrap_or_default();

    let candidates: FxHashSet<String> = universe
        .files
        .iter()
        .filter(|p| {
            !is_test(p)
                && SOURCE_EXTENSIONS.iter().any(|ext| p.ends_with(ext))
                && (opts.include_inits || !PACKAGE_INITS.contains(&basename(p)))
                && (prod_packages.is_empty() || prod_packages.contains(first_component(p)))
        })
        .cloned()
        .collect();

    let mut roots: Vec<String> = match &opts.roots {
        Some(explicit) => explicit
            .iter()
            .filter(|r| universe.files.contains(r.as_str()))
            .cloned()
            .collect(),
        None => {
            let mut found = Vec::new();
            for (dir, manifest) in &analysis.manifests {
                for name in manifest.roots.keys() {
                    let path = if dir.is_empty() {
                        name.clone()
                    } else {
                        format!("{dir}/{name}")
                    };
                    if is_test(&path) {
                        continue;
                    }
                    if prod_packages.is_empty() || prod_packages.contains(first_component(&path)) {
                        found.push(path);
                    }
                }
            }
            found
        }
    };
    roots.sort();
    roots.dedup();

    let mut forward: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
    let mut reverse: FxHashMap<String, FxHashSet<String>> = FxHashMap::default();
    for f in &analysis.facts {
        forward
            .entry(f.src.clone())
            .or_default()
            .insert(f.dst.clone());
        reverse
            .entry(f.dst.clone())
            .or_default()
            .insert(f.src.clone());
    }

    let reachable_from_prod =
        bfs_reachable(roots.iter().map(|s| s.as_str()), &forward, &tracked_inits);
    let mut reachable_production: Vec<String> = candidates
        .iter()
        .filter(|p| reachable_from_prod.contains(p.as_str()))
        .cloned()
        .collect();
    reachable_production.sort();

    let mut unreached_sorted: Vec<String> = candidates
        .iter()
        .filter(|p| !reachable_from_prod.contains(p.as_str()))
        .cloned()
        .collect();
    unreached_sorted.sort();

    let mut disconnected_islands: Vec<String> = Vec::new();
    let mut fake_test_islands: Vec<String> = Vec::new();
    let mut clusters: Vec<IslandClusterJson> = Vec::new();
    let mut diagnostics: Vec<Diagnostic> = Vec::new();

    if !unreached_sorted.is_empty() {
        let test_dirs: FxHashSet<&str> = root_manifest
            .and_then(|m| m.roles.get("tests"))
            .map(|v| v.iter().map(|s| s.as_str()).collect())
            .unwrap_or_default();
        let test_files: FxHashSet<String> = universe
            .files
            .iter()
            .filter(|p| {
                is_test(p) || (!test_dirs.is_empty() && test_dirs.contains(first_component(p)))
            })
            .cloned()
            .collect();
        let reachable_from_tests = bfs_reachable(
            test_files.iter().map(|s| s.as_str()),
            &forward,
            &tracked_inits,
        );
        let mut fake_set: FxHashSet<String> = FxHashSet::default();
        for p in &unreached_sorted {
            if reachable_from_tests.contains(p.as_str()) {
                fake_test_islands.push(p.clone());
                fake_set.insert(p.clone());
            } else {
                disconnected_islands.push(p.clone());
            }
        }

        let unreached_set: FxHashSet<&str> = unreached_sorted.iter().map(|s| s.as_str()).collect();
        let mut adj: FxHashMap<&str, FxHashSet<&str>> = unreached_set
            .iter()
            .map(|&n| (n, FxHashSet::default()))
            .collect();
        for &u in &unreached_set {
            if let Some(nexts) = forward.get(u) {
                for v in nexts {
                    if unreached_set.contains(v.as_str()) {
                        adj.entry(u).or_default().insert(v.as_str());
                        adj.entry(v.as_str()).or_default().insert(u);
                    }
                }
            }
        }
        let mut seen: FxHashSet<&str> = FxHashSet::default();
        for node in &unreached_sorted {
            if !seen.insert(node.as_str()) {
                continue;
            }
            let mut stack = vec![node.as_str()];
            let mut comp: Vec<String> = Vec::new();
            while let Some(curr) = stack.pop() {
                comp.push(curr.to_string());
                if let Some(neighbors) = adj.get(curr) {
                    for &nxt in neighbors {
                        if seen.insert(nxt) {
                            stack.push(nxt);
                        }
                    }
                }
            }
            comp.sort();
            let is_test_preserved = comp
                .iter()
                .any(|f| reachable_from_tests.contains(f.as_str()));
            let mut importers_set: BTreeSet<String> = BTreeSet::new();
            for f in &comp {
                if let Some(preds) = reverse.get(f) {
                    for pred in preds {
                        if test_files.contains(pred.as_str()) || is_test(pred) {
                            importers_set.insert(pred.clone());
                        }
                    }
                }
            }
            clusters.push(IslandClusterJson {
                files: comp,
                is_test_preserved,
                test_importers: importers_set.into_iter().collect(),
            });
        }
        clusters.sort_by(|a, b| {
            b.files
                .len()
                .cmp(&a.files.len())
                .then_with(|| a.files[0].cmp(&b.files[0]))
        });

        let mut cluster_by_file: FxHashMap<&str, usize> = FxHashMap::default();
        for (idx, cluster) in clusters.iter().enumerate() {
            for f in &cluster.files {
                cluster_by_file.insert(f.as_str(), idx);
            }
        }

        for path in &unreached_sorted {
            if !opts.targets.is_empty()
                && !opts.targets.iter().any(|t| t.is_empty() || within(path, t))
            {
                continue;
            }
            let cluster_info = cluster_by_file.get(path.as_str()).and_then(|&idx| {
                let c = &clusters[idx];
                if c.files.len() > 1 {
                    let sample: Vec<&str> = c.files.iter().take(4).map(|s| s.as_str()).collect();
                    Some(format!(
                        "island cluster ({} files): {}",
                        c.files.len(),
                        sample.join(", ")
                    ))
                } else {
                    None
                }
            });

            if fake_set.contains(path.as_str()) {
                let mut direct_tests: Vec<&str> = reverse
                    .get(path)
                    .into_iter()
                    .flatten()
                    .filter(|pred| is_test(pred) || reachable_from_tests.contains(pred.as_str()))
                    .map(|s| s.as_str())
                    .collect();
                direct_tests.sort();
                let mut hints = vec![
                    "why: dead-code linters miss isolated clusters when tests import them; production code must be reachable from a production root in [roots]"
                        .to_string(),
                    "action: wire this module into a production assembly root, or delete this dead code island along with its fake-preserving tests"
                        .to_string(),
                ];
                if !direct_tests.is_empty() {
                    let sample: Vec<&str> = direct_tests.into_iter().take(3).collect();
                    hints.push(format!("test importers: {}", sample.join(", ")));
                }
                if let Some(info) = cluster_info {
                    hints.push(info);
                }
                diagnostics.push(Diagnostic::with_hints(
                    path,
                    1,
                    Code::FakeTestOnlyIsland,
                    "production module is unreachable from any [roots] entrypoint, preserved only by tests",
                    hints,
                ));
            } else {
                let mut hints = vec![
                    "why: this module has no paths from any [roots] entrypoint or test suite"
                        .to_string(),
                    "action: safely delete this module (GC), or declare it in [roots] if it is a new entrypoint"
                        .to_string(),
                ];
                if let Some(info) = cluster_info {
                    hints.push(info);
                }
                diagnostics.push(Diagnostic::with_hints(
                    path,
                    1,
                    Code::DisconnectedIsland,
                    "production module has 0 incoming paths from production roots or test suites (disconnected dead code island)",
                    hints,
                ));
            }
        }
    }

    let is_clean = disconnected_islands.is_empty() && fake_test_islands.is_empty();
    if opts.as_json {
        let payload = ReachReportJson {
            roots,
            reachable_count: reachable_production.len(),
            reachable_production,
            disconnected_islands,
            fake_test_islands,
            clusters,
            diagnostics: diagnostics
                .iter()
                .map(|d| ReachDiagJson {
                    path: d.path.clone(),
                    line: d.line,
                    code: d.code.as_str().to_string(),
                    message: d.message.clone(),
                    hints: d.hints.clone(),
                })
                .collect(),
        };
        let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
        let code = if opts.check && !is_clean { 1 } else { 0 };
        return Ok((code, vec![text], Vec::new()));
    }

    let mut stdout = vec![format!(
        "meizel reachability: {} production roots reach {} production modules; {} disconnected islands, {} fake-test-only islands across {} island clusters",
        roots.len(),
        reachable_production.len(),
        disconnected_islands.len(),
        fake_test_islands.len(),
        clusters.len()
    )];
    let shown = match opts.limit {
        Some(limit) => &diagnostics[..limit.min(diagnostics.len())],
        None => &diagnostics[..],
    };
    for d in shown {
        stdout.push(d.render());
    }
    let mut stderr = Vec::new();
    if opts.limit.is_some() && diagnostics.len() > shown.len() {
        stderr.push(format!(
            "meizel: ({} diagnostics not shown)",
            diagnostics.len() - shown.len()
        ));
    }
    let code = if opts.check && !diagnostics.is_empty() {
        1
    } else {
        0
    };
    Ok((code, stdout, stderr))
}
