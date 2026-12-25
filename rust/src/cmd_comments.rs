use std::collections::BTreeMap;
use std::fs;
use std::sync::LazyLock;

use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use rayon::prelude::*;
use regex::Regex;
use ruff_python_ast as py_ast;
use ruff_python_ast::token::TokenKind;
use ruff_python_ast::visitor::{
    Visitor as PyVisitor, walk_except_handler, walk_expr, walk_pattern, walk_stmt,
};
use ruff_python_parser::parse_module;
use ruff_source_file::LineIndex;
use ruff_text_size::{Ranged, TextRange, TextSize};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{Code, Diagnostic, is_test_file, py_repr};
use crate::policy::{POLICY, Policy, load_policy};
use crate::universe::Universe;

const TS_COMMENT_EXTENSIONS: &[&str] =
    &[".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

static PY_SHEBANG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^#!/usr/bin/(?:env python(?:3(?:\.12)?)?|python3(?:\.12)?)$")
        .expect("valid python shebang regex")
});
static TS_SHEBANG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^#!/usr/bin/(?:env node|node)$").expect("valid node shebang regex")
});
static LINT_BARE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:# noqa: [A-Z]+[0-9]{3,4}(?:, ?[A-Z]+[0-9]{3,4})*|# pyright: ignore\[report[A-Z][A-Za-z0-9]+(?:, ?report[A-Z][A-Za-z0-9]+)*\])$",
    )
    .expect("valid lint bare regex")
});
static LINT_INLINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:# noqa: [A-Z]+[0-9]{3,4}(?:, ?[A-Z]+[0-9]{3,4})*|# pyright: ignore\[report[A-Z][A-Za-z0-9]+(?:, ?report[A-Z][A-Za-z0-9]+)*\])(?:[ \t]+.*)?$",
    )
    .expect("valid lint inline regex")
});

#[derive(Debug, Clone)]
struct CommentOptions {
    link_prefix: String,
    inline_directives: Vec<String>,
    allow_fixture_docstrings: bool,
    docstring_marker_symbols: FxHashSet<String>,
    docstring_paths: Vec<String>,
}

#[derive(Debug, Clone)]
struct CommentsConfig {
    mode: String,
    baseline: String,
    options: CommentOptions,
    exclude_paths: Vec<String>,
}

#[derive(Debug, Clone)]
struct CommentBlock {
    line: usize,
    end_line: usize,
    kind: &'static str,
    text: String,
    raw_text: String,
}

#[derive(Debug, Clone)]
struct CommentLink {
    line: usize,
    target: String,
}

#[derive(Debug, Clone)]
struct CommentProblem {
    line: usize,
    code: Code,
    message: String,
}

#[derive(Debug, Clone)]
struct CommentScan {
    blocks: Vec<CommentBlock>,
    links: Vec<CommentLink>,
    problems: Vec<CommentProblem>,
}

fn canonical_path(value: &str) -> bool {
    if value.is_empty() || value.starts_with('/') || value.contains('\\') {
        return false;
    }
    if value == "." {
        return true;
    }
    value
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn glob_to_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let bytes = pattern.as_bytes();
    let mut out = String::from("^");
    let mut index = 0usize;
    while index < bytes.len() {
        if pattern[index..].starts_with("**/") {
            out.push_str("(?:.*/)?");
            index += 3;
        } else if pattern[index..].starts_with("**") {
            out.push_str(".*");
            index += 2;
        } else if bytes[index] == b'*' {
            out.push_str("[^/]*");
            index += 1;
        } else if bytes[index] == b'?' {
            out.push_str("[^/]");
            index += 1;
        } else {
            let ch = pattern[index..]
                .chars()
                .next()
                .expect("index is on utf-8 char boundary");
            out.push_str(&regex::escape(&ch.to_string()));
            index += ch.len_utf8();
        }
    }
    out.push('$');
    Regex::new(&out)
}

fn read_config(policy: &Policy) -> (CommentsConfig, Vec<Diagnostic>) {
    let mode = policy
        .names("comments", "mode")
        .into_iter()
        .next()
        .unwrap_or_else(|| "off".to_string());
    let baseline = policy
        .names("comments", "baseline")
        .into_iter()
        .next()
        .unwrap_or_default();
    let link_prefix = policy
        .names("comments", "link-prefix")
        .into_iter()
        .next()
        .unwrap_or_default();
    let inline_directives = policy.names("comments", "inline-directives");
    let fixture_vals = policy.names("comments", "allow-fixture-docstrings");
    let allow_fixture_docstrings = fixture_vals.len() == 1 && fixture_vals[0] == "true";
    let docstring_marker_symbols = policy
        .names("comments", "docstring-marker-symbols")
        .into_iter()
        .collect();
    let docstring_paths = policy.names("comments", "docstring-paths");
    let exclude_paths = policy.names("comments", "exclude-paths");

    let config = CommentsConfig {
        mode: mode.clone(),
        baseline: baseline.clone(),
        options: CommentOptions {
            link_prefix: link_prefix.clone(),
            inline_directives: inline_directives.clone(),
            allow_fixture_docstrings,
            docstring_marker_symbols,
            docstring_paths,
        },
        exclude_paths,
    };

    if !matches!(mode.as_str(), "off" | "ratchet" | "strict") {
        return (
            config,
            vec![Diagnostic::plain(
                POLICY,
                policy.line_of("mode", Some("comments")),
                Code::PolicySyntax,
                format!(
                    "[comments] mode must be off, ratchet or strict, not {}",
                    py_repr(&mode)
                ),
            )],
        );
    }
    if mode == "off" {
        return (config, Vec::new());
    }

    let mut problems = Vec::new();
    if mode == "ratchet" && baseline.is_empty() {
        problems.push(Diagnostic::with_hints(
            POLICY,
            policy.line_of("mode", Some("comments")),
            Code::PolicySyntax,
            "[comments] baseline is required when mode = \"ratchet\"",
            vec!["set baseline = \"meizel.comments_baseline.json\" under [comments]".to_string()],
        ));
    }
    if !baseline.is_empty() && !canonical_path(&baseline) {
        problems.push(Diagnostic::plain(
            POLICY,
            policy.line_of("baseline", Some("comments")),
            Code::PolicySyntax,
            format!(
                "[comments] baseline {} must be a canonical repository-relative path",
                py_repr(&baseline)
            ),
        ));
    }
    if !link_prefix.is_empty() && link_prefix.chars().any(char::is_whitespace) {
        problems.push(Diagnostic::plain(
            POLICY,
            policy.line_of("link-prefix", Some("comments")),
            Code::PolicySyntax,
            format!(
                "[comments] link-prefix {} must not contain whitespace",
                py_repr(&link_prefix)
            ),
        ));
    }
    for pattern in &inline_directives {
        if let Err(err) = Regex::new(pattern) {
            problems.push(Diagnostic::plain(
                POLICY,
                policy.line_of(pattern, Some("comments")),
                Code::PolicySyntax,
                format!(
                    "[comments] inline-directives pattern {} is invalid regex: {err}",
                    py_repr(pattern)
                ),
            ));
        }
    }
    (config, problems)
}

fn expand_tabs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut col = 0usize;
    for ch in s.chars() {
        match ch {
            '\t' => {
                let spaces = 8 - (col % 8);
                for _ in 0..spaces {
                    out.push(' ');
                }
                col += spaces;
            }
            '\n' | '\r' => {
                out.push(ch);
                col = 0;
            }
            _ => {
                out.push(ch);
                col += 1;
            }
        }
    }
    out
}

fn cleandoc(doc: &str) -> String {
    let expanded = expand_tabs(doc);
    let mut lines: Vec<String> = expanded.split('\n').map(str::to_string).collect();
    let mut margin = usize::MAX;
    for line in lines.iter().skip(1) {
        let content = line.trim_start_matches(' ').len();
        if content > 0 {
            let indent = line.len() - content;
            margin = margin.min(indent);
        }
    }
    if let Some(first) = lines.first_mut() {
        *first = first.trim_start().to_string();
    }
    if margin < usize::MAX {
        for line in lines.iter_mut().skip(1) {
            let drop = margin.min(line.len());
            *line = line[drop..].to_string();
        }
    }
    let first = lines
        .iter()
        .position(|l| !l.is_empty())
        .unwrap_or(lines.len());
    let last = lines
        .iter()
        .rposition(|l| !l.is_empty())
        .map_or(first, |i| i + 1);
    lines[first..last].join("\n")
}

fn is_test_module(path: &str) -> bool {
    path.contains("/tests/") || path.starts_with("tests/") || is_test_file(path)
}

struct MarkerFinder<'a> {
    markers: &'a FxHashSet<String>,
    found: bool,
}

impl<'a> PyVisitor<'a> for MarkerFinder<'_> {
    fn visit_stmt(&mut self, stmt: &'a py_ast::Stmt) {
        if self.found {
            return;
        }
        match stmt {
            py_ast::Stmt::FunctionDef(f) if self.markers.contains(f.name.as_str()) => {
                self.found = true;
                return;
            }
            py_ast::Stmt::Assign(a)
                if a.targets.iter().any(
                    |t| matches!(t, py_ast::Expr::Name(n) if self.markers.contains(n.id.as_str())),
                ) =>
            {
                self.found = true;
                return;
            }
            py_ast::Stmt::AnnAssign(a) => {
                if matches!(&*a.target, py_ast::Expr::Name(n) if self.markers.contains(n.id.as_str()))
                {
                    self.found = true;
                    return;
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

fn declares_marker(module: &py_ast::ModModule, markers: &FxHashSet<String>) -> bool {
    if markers.is_empty() {
        return false;
    }
    let mut finder = MarkerFinder {
        markers,
        found: false,
    };
    for stmt in &module.body {
        finder.visit_stmt(stmt);
        if finder.found {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct ScopeBindings {
    names: FxHashMap<String, usize>,
    attribute_writes: FxHashSet<String>,
    star_import: bool,
    native_fixture_mutated: bool,
    globals: FxHashSet<String>,
}

fn pytest_imports(stmt: &py_ast::Stmt) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    match stmt {
        py_ast::Stmt::Import(imp) => {
            for alias in &imp.names {
                if alias.name.as_str() == "pytest" {
                    let bound = alias
                        .asname
                        .as_ref()
                        .map_or(alias.name.as_str(), |a| a.as_str());
                    out.push((bound.to_string(), "module"));
                }
            }
        }
        py_ast::Stmt::ImportFrom(imp)
            if imp.level == 0 && imp.module.as_ref().is_some_and(|m| m.as_str() == "pytest") =>
        {
            for alias in &imp.names {
                if alias.name.as_str() == "fixture" {
                    let bound = alias
                        .asname
                        .as_ref()
                        .map_or(alias.name.as_str(), |a| a.as_str());
                    out.push((bound.to_string(), "fixture"));
                }
            }
        }
        _ => {}
    }
    out
}

impl<'a> PyVisitor<'a> for ScopeBindings {
    fn visit_stmt(&mut self, stmt: &'a py_ast::Stmt) {
        match stmt {
            py_ast::Stmt::Global(g) => {
                for name in &g.names {
                    self.globals.insert(name.as_str().to_string());
                }
            }
            py_ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    let bound = alias.asname.as_ref().map_or_else(
                        || alias.name.split('.').next().unwrap_or(alias.name.as_str()),
                        |a| a.as_str(),
                    );
                    *self.names.entry(bound.to_string()).or_insert(0) += 1;
                }
            }
            py_ast::Stmt::ImportFrom(imp) => {
                for alias in &imp.names {
                    if alias.name.as_str() == "*" {
                        self.star_import = true;
                    }
                    let bound = alias
                        .asname
                        .as_ref()
                        .map_or(alias.name.as_str(), |a| a.as_str());
                    *self.names.entry(bound.to_string()).or_insert(0) += 1;
                }
            }
            py_ast::Stmt::FunctionDef(f) => {
                *self.names.entry(f.name.as_str().to_string()).or_insert(0) += 1;
                self.visit_parameters(&f.parameters);
                for dec in &f.decorator_list {
                    self.visit_expr(&dec.expression);
                }
                if let Some(ref ret) = f.returns {
                    self.visit_expr(ret);
                }
            }
            py_ast::Stmt::ClassDef(c) => {
                *self.names.entry(c.name.as_str().to_string()).or_insert(0) += 1;
                if let Some(ref args) = c.arguments {
                    for base in &args.args {
                        self.visit_expr(base);
                    }
                    for kw in &args.keywords {
                        self.visit_expr(&kw.value);
                    }
                }
                for dec in &c.decorator_list {
                    self.visit_expr(&dec.expression);
                }
                let nested = scope_bindings(&c.body);
                for g in &nested.globals {
                    self.globals.insert(g.clone());
                    if let Some(&count) = nested.names.get(g) {
                        *self.names.entry(g.clone()).or_insert(0) += count;
                    }
                }
                let mut imports: FxHashMap<String, &'static str> = FxHashMap::default();
                for inner in &c.body {
                    for (name, kind) in pytest_imports(inner) {
                        imports.insert(name, kind);
                    }
                }
                self.native_fixture_mutated |= nested.native_fixture_mutated
                    || nested
                        .attribute_writes
                        .iter()
                        .any(|n| imports.get(n) == Some(&"module"));
                self.attribute_writes.extend(nested.attribute_writes);
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_except_handler(&mut self, handler: &'a py_ast::ExceptHandler) {
        let py_ast::ExceptHandler::ExceptHandler(eh) = handler;
        if let Some(ref name) = eh.name {
            *self.names.entry(name.as_str().to_string()).or_insert(0) += 1;
        }
        walk_except_handler(self, handler);
    }

    fn visit_pattern(&mut self, pattern: &'a py_ast::Pattern) {
        match pattern {
            py_ast::Pattern::MatchAs(p) => {
                if let Some(ref name) = p.name {
                    *self.names.entry(name.as_str().to_string()).or_insert(0) += 1;
                }
                walk_pattern(self, pattern);
            }
            py_ast::Pattern::MatchStar(p) => {
                if let Some(ref name) = p.name {
                    *self.names.entry(name.as_str().to_string()).or_insert(0) += 1;
                }
            }
            py_ast::Pattern::MatchMapping(p) => {
                if let Some(ref rest) = p.rest {
                    *self.names.entry(rest.as_str().to_string()).or_insert(0) += 1;
                }
                walk_pattern(self, pattern);
            }
            _ => walk_pattern(self, pattern),
        }
    }

    fn visit_expr(&mut self, expr: &'a py_ast::Expr) {
        match expr {
            py_ast::Expr::Name(n) => {
                if matches!(n.ctx, py_ast::ExprContext::Store | py_ast::ExprContext::Del) {
                    *self.names.entry(n.id.as_str().to_string()).or_insert(0) += 1;
                }
            }
            py_ast::Expr::Attribute(a) => {
                if matches!(a.ctx, py_ast::ExprContext::Store | py_ast::ExprContext::Del)
                    && a.attr.as_str() == "fixture"
                    && let py_ast::Expr::Name(n) = &*a.value
                {
                    self.attribute_writes.insert(n.id.as_str().to_string());
                }
                walk_expr(self, expr);
            }
            py_ast::Expr::Call(c) => {
                if let py_ast::Expr::Name(f) = &*c.func
                    && matches!(f.id.as_str(), "setattr" | "delattr")
                    && let Some(py_ast::Expr::Name(n)) = c.arguments.args.first()
                {
                    self.attribute_writes.insert(n.id.as_str().to_string());
                }
                walk_expr(self, expr);
            }
            _ => walk_expr(self, expr),
        }
    }
}

fn scope_bindings(body: &[py_ast::Stmt]) -> ScopeBindings {
    let mut bindings = ScopeBindings::default();
    for stmt in body {
        bindings.visit_stmt(stmt);
    }
    bindings
}

fn imported_fixture_names(
    body: &[py_ast::Stmt],
    inherited: &FxHashMap<String, &'static str>,
    bindings: &ScopeBindings,
) -> FxHashMap<String, &'static str> {
    if bindings.star_import || bindings.native_fixture_mutated {
        return FxHashMap::default();
    }
    let mut imports: FxHashMap<String, &'static str> = inherited
        .iter()
        .filter(|(name, _)| !bindings.names.contains_key(name.as_str()))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    for stmt in body {
        for (name, kind) in pytest_imports(stmt) {
            if bindings.names.get(&name).copied() == Some(1) {
                imports.insert(name, kind);
            }
        }
    }
    if bindings
        .attribute_writes
        .iter()
        .any(|name| imports.get(name) == Some(&"module"))
    {
        return FxHashMap::default();
    }
    imports
}

fn is_fixture_decorator(
    mut expr: &py_ast::Expr,
    imports: &FxHashMap<String, &'static str>,
) -> bool {
    if let py_ast::Expr::Call(c) = expr {
        if !c.arguments.args.is_empty() {
            return false;
        }
        expr = &c.func;
    }
    match expr {
        py_ast::Expr::Name(n) => imports.get(n.id.as_str()) == Some(&"fixture"),
        py_ast::Expr::Attribute(a) => {
            a.attr.as_str() == "fixture"
                && matches!(&*a.value, py_ast::Expr::Name(n) if imports.get(n.id.as_str()) == Some(&"module"))
        }
        _ => false,
    }
}

fn fixtures_in_scope(
    body: &[py_ast::Stmt],
    inherited: &FxHashMap<String, &'static str>,
    classes: bool,
) -> FxHashSet<String> {
    let bindings = scope_bindings(body);
    let allowed = imported_fixture_names(body, inherited, &bindings);
    let mut available: FxHashMap<String, &'static str> = inherited
        .iter()
        .filter(|(k, _)| allowed.contains_key(k.as_str()))
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let mut owners = FxHashSet::default();
    for stmt in body {
        for (name, kind) in pytest_imports(stmt) {
            if allowed.contains_key(&name) {
                available.insert(name, kind);
            }
        }
        match stmt {
            py_ast::Stmt::FunctionDef(f)
                if bindings.names.get(f.name.as_str()).copied() == Some(1)
                    && f.decorator_list.len() == 1
                    && is_fixture_decorator(&f.decorator_list[0].expression, &available) =>
            {
                owners.insert(f.name.as_str().to_string());
            }
            py_ast::Stmt::ClassDef(c)
                if classes
                    && c.decorator_list.is_empty()
                    && bindings.names.get(c.name.as_str()).copied() == Some(1) =>
            {
                for name in fixtures_in_scope(&c.body, &available, false) {
                    owners.insert(format!("{}.{name}", c.name.as_str()));
                }
            }
            _ => {}
        }
    }
    owners
}

fn fixture_owners(module: &py_ast::ModModule) -> FxHashSet<String> {
    fixtures_in_scope(&module.body, &FxHashMap::default(), true)
}

fn assignment_name(stmt: &py_ast::Stmt) -> bool {
    match stmt {
        py_ast::Stmt::AnnAssign(a) => matches!(&*a.target, py_ast::Expr::Name(_)),
        py_ast::Stmt::Assign(a) => {
            a.targets.len() == 1 && matches!(a.targets[0], py_ast::Expr::Name(_))
        }
        _ => false,
    }
}

fn range_block(
    text: &str,
    line_index: &LineIndex,
    range: TextRange,
    kind: &'static str,
    value: String,
) -> CommentBlock {
    let start = range.start();
    let end_pos = range.end().checked_sub(TextSize::new(1)).unwrap_or(start);
    let line = line_index.line_index(start).get();
    let end_line = line_index.line_index(end_pos).get();
    let raw_text = text[start.to_usize()..range.end().to_usize()].to_string();
    CommentBlock {
        line,
        end_line,
        kind,
        text: value,
        raw_text,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_py_body_strings(
    body: &[py_ast::Stmt],
    scope: &mut Vec<String>,
    text: &str,
    line_index: &LineIndex,
    fixtures: &FxHashSet<String>,
    exempt_docstrings: bool,
    doc_ranges: &mut FxHashSet<TextRange>,
    blocks: &mut Vec<CommentBlock>,
) {
    let owner = if scope.is_empty() {
        "<module>".to_string()
    } else {
        scope.join(".")
    };
    if let Some(py_ast::Stmt::Expr(first)) = body.first()
        && let py_ast::Expr::StringLiteral(sl) = &*first.value
    {
        doc_ranges.insert(first.range);
        if !exempt_docstrings && !fixtures.contains(&owner) {
            blocks.push(range_block(
                text,
                line_index,
                first.range,
                "docstring",
                cleandoc(sl.value.to_str()),
            ));
        }
    }
    for pair in body.windows(2) {
        if assignment_name(&pair[0])
            && let py_ast::Stmt::Expr(expr_stmt) = &pair[1]
            && let py_ast::Expr::StringLiteral(sl) = &*expr_stmt.value
        {
            doc_ranges.insert(expr_stmt.range);
            if !exempt_docstrings {
                blocks.push(range_block(
                    text,
                    line_index,
                    expr_stmt.range,
                    "docstring",
                    cleandoc(sl.value.to_str()),
                ));
            }
        }
    }
    for stmt in body {
        collect_py_stmt_strings(
            stmt,
            scope,
            text,
            line_index,
            fixtures,
            exempt_docstrings,
            doc_ranges,
            blocks,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_py_stmt_strings(
    stmt: &py_ast::Stmt,
    scope: &mut Vec<String>,
    text: &str,
    line_index: &LineIndex,
    fixtures: &FxHashSet<String>,
    exempt_docstrings: bool,
    doc_ranges: &mut FxHashSet<TextRange>,
    blocks: &mut Vec<CommentBlock>,
) {
    match stmt {
        py_ast::Stmt::ClassDef(c) => {
            scope.push(c.name.as_str().to_string());
            collect_py_body_strings(
                &c.body,
                scope,
                text,
                line_index,
                fixtures,
                exempt_docstrings,
                doc_ranges,
                blocks,
            );
            scope.pop();
        }
        py_ast::Stmt::FunctionDef(f) => {
            scope.push(f.name.as_str().to_string());
            collect_py_body_strings(
                &f.body,
                scope,
                text,
                line_index,
                fixtures,
                exempt_docstrings,
                doc_ranges,
                blocks,
            );
            scope.pop();
        }
        py_ast::Stmt::Expr(expr_stmt)
            if matches!(&*expr_stmt.value, py_ast::Expr::StringLiteral(_))
                && !doc_ranges.contains(&expr_stmt.range) =>
        {
            if let py_ast::Expr::StringLiteral(sl) = &*expr_stmt.value {
                blocks.push(range_block(
                    text,
                    line_index,
                    expr_stmt.range,
                    "unused-string",
                    sl.value.to_str().to_string(),
                ));
            }
        }
        py_ast::Stmt::If(node) => {
            for child in &node.body {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
            for clause in &node.elif_else_clauses {
                for child in &clause.body {
                    collect_py_stmt_strings(
                        child,
                        scope,
                        text,
                        line_index,
                        fixtures,
                        exempt_docstrings,
                        doc_ranges,
                        blocks,
                    );
                }
            }
        }
        py_ast::Stmt::For(node) => {
            for child in node.body.iter().chain(&node.orelse) {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
        }
        py_ast::Stmt::While(node) => {
            for child in node.body.iter().chain(&node.orelse) {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
        }
        py_ast::Stmt::With(node) => {
            for child in &node.body {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
        }
        py_ast::Stmt::Try(node) => {
            for child in &node.body {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
            for h in &node.handlers {
                let py_ast::ExceptHandler::ExceptHandler(eh) = h;
                for child in &eh.body {
                    collect_py_stmt_strings(
                        child,
                        scope,
                        text,
                        line_index,
                        fixtures,
                        exempt_docstrings,
                        doc_ranges,
                        blocks,
                    );
                }
            }
            for child in node.orelse.iter().chain(&node.finalbody) {
                collect_py_stmt_strings(
                    child,
                    scope,
                    text,
                    line_index,
                    fixtures,
                    exempt_docstrings,
                    doc_ranges,
                    blocks,
                );
            }
        }
        py_ast::Stmt::Match(node) => {
            for case in &node.cases {
                for child in &case.body {
                    collect_py_stmt_strings(
                        child,
                        scope,
                        text,
                        line_index,
                        fixtures,
                        exempt_docstrings,
                        doc_ranges,
                        blocks,
                    );
                }
            }
        }
        _ => {}
    }
}

fn strip_hash(raw: &str) -> &str {
    let body = raw.strip_prefix('#').unwrap_or(raw);
    body.strip_prefix(' ').unwrap_or(body)
}

fn merge_hash_comments(comments: &[(usize, usize, String)]) -> Vec<CommentBlock> {
    let mut blocks = Vec::new();
    let mut index = 0usize;
    while index < comments.len() {
        let (start_line, col, ref first_raw) = comments[index];
        let mut end_line = start_line;
        let mut bodies = vec![strip_hash(first_raw)];
        let mut raws = vec![first_raw.as_str()];
        let mut cursor = index + 1;
        while cursor < comments.len() {
            let (next_line, next_col, ref next_raw) = comments[cursor];
            if next_col != col || next_line != end_line + 1 {
                break;
            }
            bodies.push(strip_hash(next_raw));
            raws.push(next_raw.as_str());
            end_line = next_line;
            cursor += 1;
        }
        blocks.push(CommentBlock {
            line: start_line,
            end_line,
            kind: "comment",
            text: bodies.join("\n").trim_matches('\n').to_string(),
            raw_text: raws.join("\n"),
        });
        index = cursor;
    }
    blocks
}

fn scan_python_file(
    universe: &Universe,
    path: &str,
    options: &CommentOptions,
    link_pattern: Option<&Regex>,
    directives: &[Regex],
    doc_globs: &[Regex],
) -> CommentScan {
    let raw = match fs::read(universe.root.join(path)) {
        Ok(b) => b,
        Err(e) => {
            return CommentScan {
                blocks: Vec::new(),
                links: Vec::new(),
                problems: vec![CommentProblem {
                    line: 1,
                    code: Code::CodeComment,
                    message: format!("cannot read file: {e}"),
                }],
            };
        }
    };
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => {
            return CommentScan {
                blocks: Vec::new(),
                links: Vec::new(),
                problems: vec![CommentProblem {
                    line: 1,
                    code: Code::CodeComment,
                    message: format!("cannot decode UTF-8: {e}"),
                }],
            };
        }
    };
    let line_index = LineIndex::from_source_text(&text);
    let parsed = match parse_module(&text) {
        Ok(p) => p,
        Err(e) => {
            let line = line_index.line_index(e.location.start()).get();
            return CommentScan {
                blocks: Vec::new(),
                links: Vec::new(),
                problems: vec![CommentProblem {
                    line,
                    code: Code::CodeComment,
                    message: e.to_string(),
                }],
            };
        }
    };
    let module = parsed.syntax();
    let exempt_docstrings = !is_test_module(path)
        && (doc_globs.iter().any(|g| g.is_match(path))
            || declares_marker(module, &options.docstring_marker_symbols));
    let fixtures = if options.allow_fixture_docstrings {
        fixture_owners(module)
    } else {
        FxHashSet::default()
    };

    let mut scope = Vec::new();
    let mut doc_ranges = FxHashSet::default();
    let mut blocks = Vec::new();
    collect_py_body_strings(
        &module.body,
        &mut scope,
        &text,
        &line_index,
        &fixtures,
        exempt_docstrings,
        &mut doc_ranges,
        &mut blocks,
    );

    let mut links = Vec::new();
    let mut raw_comments: Vec<(usize, usize, String)> = Vec::new();
    for tok in parsed.tokens().iter() {
        if tok.kind() != TokenKind::Comment {
            continue;
        }
        let range = tok.range();
        let start = range.start().to_usize();
        let end = range.end().to_usize();
        let line_no = line_index.line_index(range.start());
        let line = line_no.get();
        let line_start = line_index.line_start(line_no, &text).to_usize();
        let col = text[line_start..start].chars().count();
        let raw_tok = text[start..end].trim_end_matches('\r');
        if line == 1 && col == 0 && PY_SHEBANG_RE.is_match(raw_tok) {
            continue;
        }
        if let Some(lp) = link_pattern
            && let Some(cap) = lp.captures(raw_tok)
            && let Some(target) = cap.get(1)
        {
            links.push(CommentLink {
                line,
                target: target.as_str().to_string(),
            });
            continue;
        }
        let standalone = text[line_start..start].trim().is_empty();
        if (standalone && LINT_BARE_RE.is_match(raw_tok))
            || (!standalone && LINT_INLINE_RE.is_match(raw_tok))
        {
            continue;
        }
        let stripped = raw_tok.trim();
        if directives.iter().any(|re| re.is_match(stripped)) {
            continue;
        }
        raw_comments.push((line, col, raw_tok.to_string()));
    }
    blocks.extend(merge_hash_comments(&raw_comments));
    blocks.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.end_line.cmp(&b.end_line))
            .then_with(|| a.kind.cmp(b.kind))
    });
    CommentScan {
        blocks,
        links,
        problems: Vec::new(),
    }
}

struct TsLineTable {
    starts: Vec<usize>,
}

impl TsLineTable {
    fn new(source: &str) -> Self {
        let mut starts = vec![0usize];
        for (idx, b) in source.bytes().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self { starts }
    }

    fn line_at(&self, offset: usize) -> usize {
        self.starts.partition_point(|&s| s <= offset)
    }

    fn column_at(&self, source: &str, offset: usize) -> usize {
        let line_idx = self.line_at(offset).saturating_sub(1);
        let start = self.starts.get(line_idx).copied().unwrap_or(0);
        let clamped = offset.min(source.len());
        if clamped <= start {
            0
        } else {
            source[start..clamped].chars().count()
        }
    }
}

struct TsCollector<'a> {
    source: &'a str,
    lines: &'a TsLineTable,
    named_starts: FxHashSet<u32>,
    unused_strings: Vec<CommentBlock>,
}

impl<'a> TsCollector<'a> {
    fn record_unused(&mut self, start: u32, end: u32, value: String) {
        let s = start as usize;
        let e = (end as usize).max(s);
        let end_pos = e.saturating_sub(1).max(s);
        self.unused_strings.push(CommentBlock {
            line: self.lines.line_at(s),
            end_line: self.lines.line_at(end_pos),
            kind: "unused-string",
            text: value,
            raw_text: self.source[s..e].to_string(),
        });
    }

    fn check_directives(
        &mut self,
        directives: &[Directive<'a>],
        allow_client: bool,
        allow_server_strict: bool,
    ) {
        for (idx, dir) in directives.iter().enumerate() {
            let val = dir.expression.value.as_str();
            let exempt = idx == 0
                && ((allow_client && val == "use client")
                    || (allow_server_strict && (val == "use strict" || val == "use server")));
            if !exempt {
                self.record_unused(dir.span.start, dir.span.end, val.to_string());
            }
        }
    }

    fn walk_stmt(&mut self, stmt: &Statement<'a>) {
        match stmt {
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.walk_stmt(s);
                }
            }
            Statement::DoWhileStatement(s) => {
                self.walk_stmt(&s.body);
                self.walk_expr(&s.test);
            }
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::StringLiteral(sl) => {
                    self.record_unused(es.span.start, es.span.end, sl.value.to_string());
                }
                Expression::TemplateLiteral(tl)
                    if tl.expressions.is_empty() && tl.quasis.len() == 1 =>
                {
                    let q = &tl.quasis[0].value;
                    let text = q.cooked.as_ref().unwrap_or(&q.raw).to_string();
                    self.record_unused(es.span.start, es.span.end, text);
                }
                other => self.walk_expr(other),
            },
            Statement::ForInStatement(s) => {
                self.walk_expr(&s.right);
                self.walk_stmt(&s.body);
            }
            Statement::ForOfStatement(s) => {
                self.walk_expr(&s.right);
                self.walk_stmt(&s.body);
            }
            Statement::ForStatement(s) => {
                if let Some(ForStatementInit::VariableDeclaration(vd)) = &s.init {
                    self.walk_var_decl(vd);
                }
                if let Some(ref test) = s.test {
                    self.walk_expr(test);
                }
                if let Some(ref update) = s.update {
                    self.walk_expr(update);
                }
                self.walk_stmt(&s.body);
            }
            Statement::IfStatement(s) => {
                self.walk_expr(&s.test);
                self.walk_stmt(&s.consequent);
                if let Some(ref alt) = s.alternate {
                    self.walk_stmt(alt);
                }
            }
            Statement::LabeledStatement(s) => {
                self.walk_stmt(&s.body);
            }
            Statement::ReturnStatement(s) => {
                if let Some(ref arg) = s.argument {
                    self.walk_expr(arg);
                }
            }
            Statement::SwitchStatement(s) => {
                self.walk_expr(&s.discriminant);
                for case in &s.cases {
                    if let Some(ref test) = case.test {
                        self.walk_expr(test);
                    }
                    for cs in &case.consequent {
                        self.walk_stmt(cs);
                    }
                }
            }
            Statement::ThrowStatement(s) => {
                self.walk_expr(&s.argument);
            }
            Statement::TryStatement(s) => {
                for bs in &s.block.body {
                    self.walk_stmt(bs);
                }
                if let Some(ref h) = s.handler {
                    for bs in &h.body.body {
                        self.walk_stmt(bs);
                    }
                }
                if let Some(ref f) = s.finalizer {
                    for bs in &f.body {
                        self.walk_stmt(bs);
                    }
                }
            }
            Statement::WhileStatement(s) => {
                self.walk_expr(&s.test);
                self.walk_stmt(&s.body);
            }
            Statement::WithStatement(s) => {
                self.walk_expr(&s.object);
                self.walk_stmt(&s.body);
            }
            Statement::VariableDeclaration(vd) => {
                self.walk_var_decl(vd);
            }
            Statement::FunctionDeclaration(f) => {
                if f.id.is_some() {
                    self.named_starts.insert(f.span.start);
                }
                self.walk_function(f);
            }
            Statement::ClassDeclaration(c) => {
                if c.id.is_some() {
                    self.named_starts.insert(c.span.start);
                }
                self.walk_class(c);
            }
            Statement::TSTypeAliasDeclaration(d) => {
                self.named_starts.insert(d.span.start);
            }
            Statement::TSInterfaceDeclaration(d) => {
                self.named_starts.insert(d.span.start);
            }
            Statement::TSEnumDeclaration(d) => {
                self.named_starts.insert(d.span.start);
            }
            Statement::TSModuleDeclaration(d) => {
                self.named_starts.insert(d.span.start);
                self.walk_ts_module(d);
            }
            Statement::TSGlobalDeclaration(d) => {
                self.check_directives(&d.body.directives, false, false);
                for s in &d.body.body {
                    self.walk_stmt(s);
                }
            }
            Statement::ExportNamedDeclaration(d) => {
                if let Some(ref decl) = d.declaration {
                    match decl {
                        Declaration::VariableDeclaration(vd) => {
                            if !vd.declarations.is_empty() {
                                self.named_starts.insert(d.span.start);
                            }
                            self.walk_var_decl(vd);
                        }
                        Declaration::FunctionDeclaration(f) => {
                            if f.id.is_some() {
                                self.named_starts.insert(d.span.start);
                            }
                            self.walk_function(f);
                        }
                        Declaration::ClassDeclaration(c) => {
                            if c.id.is_some() {
                                self.named_starts.insert(d.span.start);
                            }
                            self.walk_class(c);
                        }
                        Declaration::TSTypeAliasDeclaration(_)
                        | Declaration::TSInterfaceDeclaration(_)
                        | Declaration::TSEnumDeclaration(_) => {
                            self.named_starts.insert(d.span.start);
                        }
                        Declaration::TSModuleDeclaration(m) => {
                            self.named_starts.insert(d.span.start);
                            self.walk_ts_module(m);
                        }
                        Declaration::TSGlobalDeclaration(g) => {
                            self.check_directives(&g.body.directives, false, false);
                            for s in &g.body.body {
                                self.walk_stmt(s);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Statement::ExportDefaultDeclaration(d) => match &d.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if f.id.is_some() {
                        self.named_starts.insert(d.span.start);
                    }
                    self.walk_function(f);
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    if c.id.is_some() {
                        self.named_starts.insert(d.span.start);
                    }
                    self.walk_class(c);
                }
                ExportDefaultDeclarationKind::TSInterfaceDeclaration(_) => {
                    self.named_starts.insert(d.span.start);
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        self.walk_expr(expr);
                    }
                }
            },
            _ => {}
        }
    }

    fn walk_ts_module(&mut self, m: &TSModuleDeclaration<'a>) {
        let Some(ref body) = m.body else {
            return;
        };
        match body {
            TSModuleDeclarationBody::TSModuleDeclaration(inner) => self.walk_ts_module(inner),
            TSModuleDeclarationBody::TSModuleBlock(block) => {
                self.check_directives(&block.directives, false, false);
                for s in &block.body {
                    self.walk_stmt(s);
                }
            }
        }
    }

    fn walk_var_decl(&mut self, vd: &VariableDeclaration<'a>) {
        if vd
            .declarations
            .iter()
            .any(|d| matches!(d.id, BindingPattern::BindingIdentifier(_)))
        {
            self.named_starts.insert(vd.span.start);
        }
        for d in &vd.declarations {
            if let Some(ref init) = d.init {
                self.walk_expr(init);
            }
        }
    }

    fn walk_function(&mut self, f: &Function<'a>) {
        if let Some(ref body) = f.body {
            self.check_directives(&body.directives, false, true);
            for s in &body.statements {
                self.walk_stmt(s);
            }
        }
    }

    fn walk_class(&mut self, c: &Class<'a>) {
        for el in &c.body.body {
            match el {
                ClassElement::StaticBlock(sb) => {
                    for s in &sb.body {
                        self.walk_stmt(s);
                    }
                }
                ClassElement::MethodDefinition(m) => {
                    self.named_starts.insert(m.span.start);
                    self.walk_function(&m.value);
                }
                ClassElement::PropertyDefinition(p) => {
                    self.named_starts.insert(p.span.start);
                    if let Some(ref v) = p.value {
                        self.walk_expr(v);
                    }
                }
                ClassElement::AccessorProperty(p) => {
                    self.named_starts.insert(p.span.start);
                    if let Some(ref v) = p.value {
                        self.walk_expr(v);
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_expr(&mut self, expr: &Expression<'a>) {
        match expr {
            Expression::FunctionExpression(f) => self.walk_function(f),
            Expression::ArrowFunctionExpression(a) => {
                if a.expression {
                    if let Some(Statement::ExpressionStatement(es)) = a.body.statements.first() {
                        self.walk_expr(&es.expression);
                    }
                } else {
                    self.check_directives(&a.body.directives, false, true);
                    for s in &a.body.statements {
                        self.walk_stmt(s);
                    }
                }
            }
            Expression::ClassExpression(c) => self.walk_class(c),
            Expression::CallExpression(c) => {
                self.walk_expr(&c.callee);
                for arg in &c.arguments {
                    match arg {
                        Argument::SpreadElement(se) => self.walk_expr(&se.argument),
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.walk_expr(e);
                            }
                        }
                    }
                }
            }
            Expression::NewExpression(n) => {
                self.walk_expr(&n.callee);
                for arg in &n.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.walk_expr(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(op) => {
                            self.named_starts.insert(op.span.start);
                            self.walk_expr(&op.value);
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.walk_expr(&sp.argument);
                        }
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(se) => self.walk_expr(&se.argument),
                        other => {
                            if let Some(e) = other.as_expression() {
                                self.walk_expr(e);
                            }
                        }
                    }
                }
            }
            Expression::AssignmentExpression(a) => self.walk_expr(&a.right),
            Expression::ConditionalExpression(c) => {
                self.walk_expr(&c.test);
                self.walk_expr(&c.consequent);
                self.walk_expr(&c.alternate);
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.walk_expr(e);
                }
            }
            Expression::LogicalExpression(l) => {
                self.walk_expr(&l.left);
                self.walk_expr(&l.right);
            }
            Expression::BinaryExpression(b) => {
                self.walk_expr(&b.left);
                self.walk_expr(&b.right);
            }
            Expression::ParenthesizedExpression(p) => self.walk_expr(&p.expression),
            Expression::AwaitExpression(a) => self.walk_expr(&a.argument),
            Expression::UnaryExpression(u) => self.walk_expr(&u.argument),
            Expression::StaticMemberExpression(m) => self.walk_expr(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.walk_expr(&m.object);
                self.walk_expr(&m.expression);
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(ce) => {
                    self.walk_expr(&ce.callee);
                    for arg in &ce.arguments {
                        if let Some(e) = arg.as_expression() {
                            self.walk_expr(e);
                        }
                    }
                }
                ChainElement::StaticMemberExpression(me) => self.walk_expr(&me.object),
                ChainElement::ComputedMemberExpression(me) => {
                    self.walk_expr(&me.object);
                    self.walk_expr(&me.expression);
                }
                _ => {}
            },
            Expression::TemplateLiteral(tl) => {
                for e in &tl.expressions {
                    self.walk_expr(e);
                }
            }
            Expression::TSAsExpression(e) => self.walk_expr(&e.expression),
            Expression::TSSatisfiesExpression(e) => self.walk_expr(&e.expression),
            Expression::TSNonNullExpression(e) => self.walk_expr(&e.expression),
            Expression::JSXElement(el) => {
                for child in &el.children {
                    self.walk_jsx_child(child);
                }
            }
            Expression::JSXFragment(fr) => {
                for child in &fr.children {
                    self.walk_jsx_child(child);
                }
            }
            _ => {}
        }
    }

    fn walk_jsx_child(&mut self, child: &JSXChild<'a>) {
        match child {
            JSXChild::ExpressionContainer(ec) => {
                if let Some(e) = ec.expression.as_expression() {
                    self.walk_expr(e);
                }
            }
            JSXChild::Element(el) => {
                for nested in &el.children {
                    self.walk_jsx_child(nested);
                }
            }
            JSXChild::Fragment(fr) => {
                for nested in &fr.children {
                    self.walk_jsx_child(nested);
                }
            }
            _ => {}
        }
    }
}

struct TsRawComment {
    single_line: bool,
    line: usize,
    end_line: usize,
    column: usize,
    kind: &'static str,
    text: String,
    raw_text: String,
}

fn strip_slash(raw: &str) -> &str {
    let body = match raw.find("//") {
        Some(idx) => &raw[idx + 2..],
        None => raw,
    };
    body.strip_prefix(' ').unwrap_or(body)
}

fn merge_ts_comments(items: &[TsRawComment]) -> Vec<CommentBlock> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < items.len() {
        let first = &items[i];
        if !first.single_line {
            out.push(CommentBlock {
                line: first.line,
                end_line: first.end_line,
                kind: first.kind,
                text: first.text.clone(),
                raw_text: first.raw_text.clone(),
            });
            i += 1;
            continue;
        }
        let mut end_line = first.end_line;
        let mut bodies = vec![strip_slash(&first.raw_text)];
        let mut raws = vec![first.raw_text.as_str()];
        let mut j = i + 1;
        while j < items.len()
            && items[j].single_line
            && items[j].column == first.column
            && items[j].line == end_line + 1
        {
            bodies.push(strip_slash(&items[j].raw_text));
            raws.push(items[j].raw_text.as_str());
            end_line = items[j].end_line;
            j += 1;
        }
        out.push(CommentBlock {
            line: first.line,
            end_line,
            kind: "comment",
            text: bodies.join("\n").trim_matches('\n').to_string(),
            raw_text: raws.join("\n"),
        });
        i = j;
    }
    out
}

fn scan_ts_file(
    universe: &Universe,
    path: &str,
    link_pattern: Option<&Regex>,
    directives: &[Regex],
) -> CommentScan {
    let raw = match fs::read(universe.root.join(path)) {
        Ok(b) => b,
        Err(e) => {
            return CommentScan {
                blocks: Vec::new(),
                links: Vec::new(),
                problems: vec![CommentProblem {
                    line: 1,
                    code: Code::CodeComment,
                    message: format!("cannot read file: {e}"),
                }],
            };
        }
    };
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => {
            return CommentScan {
                blocks: Vec::new(),
                links: Vec::new(),
                problems: vec![CommentProblem {
                    line: 1,
                    code: Code::CodeComment,
                    message: format!("cannot decode UTF-8: {e}"),
                }],
            };
        }
    };

    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or_default();
    let ret = Parser::new(&alloc, &text, st).parse();
    let lines = TsLineTable::new(&text);

    if !ret.diagnostics.is_empty() {
        let first = &ret.diagnostics[0];
        let line = first
            .labels
            .first()
            .map_or(1, |l| lines.line_at(l.inner().offset() as usize));
        let message = ret
            .diagnostics
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return CommentScan {
            blocks: Vec::new(),
            links: Vec::new(),
            problems: vec![CommentProblem {
                line,
                code: Code::CodeComment,
                message,
            }],
        };
    }

    let mut collector = TsCollector {
        source: &text,
        lines: &lines,
        named_starts: FxHashSet::default(),
        unused_strings: Vec::new(),
    };
    collector.check_directives(&ret.program.directives, true, true);
    for stmt in &ret.program.body {
        collector.walk_stmt(stmt);
    }

    let mut links = Vec::new();
    let mut raw_items = Vec::new();

    if let Some(ref hb) = ret.program.hashbang {
        let span = hb.span();
        let raw_hb = text[span.start as usize..span.end as usize].trim_end_matches(['\r', '\n']);
        if !TS_SHEBANG_RE.is_match(raw_hb) {
            raw_items.push(TsRawComment {
                single_line: false,
                line: 1,
                end_line: 1,
                column: 0,
                kind: "comment",
                text: raw_hb.to_string(),
                raw_text: raw_hb.to_string(),
            });
        }
    }

    for comment in &ret.program.comments {
        let start = comment.span.start as usize;
        let end = comment.span.end as usize;
        let value = &text[start..end];
        if value == "/** @deprecated */" && collector.named_starts.contains(&comment.attached_to) {
            continue;
        }
        let line = lines.line_at(start);
        let end_line = lines.line_at(end.saturating_sub(1).max(start));
        let is_single = comment.is_line();

        if is_single
            && let Some(lp) = link_pattern
            && let Some(cap) = lp.captures(value)
            && let Some(target) = cap.get(1)
        {
            links.push(CommentLink {
                line,
                target: target.as_str().to_string(),
            });
            continue;
        }
        let trimmed = value.trim();
        if directives.iter().any(|re| re.is_match(trimmed)) {
            continue;
        }
        raw_items.push(TsRawComment {
            single_line: is_single,
            line,
            end_line,
            column: lines.column_at(&text, start),
            kind: if value.starts_with("/**") {
                "docstring"
            } else {
                "comment"
            },
            text: value.to_string(),
            raw_text: value.to_string(),
        });
    }

    let mut blocks = merge_ts_comments(&raw_items);
    blocks.extend(collector.unused_strings);
    blocks.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.end_line.cmp(&b.end_line))
            .then_with(|| a.kind.cmp(b.kind))
    });
    CommentScan {
        blocks,
        links,
        problems: Vec::new(),
    }
}

fn scan_files(
    universe: &Universe,
    policy: &Policy,
    config: &CommentsConfig,
    changed: Option<&FxHashSet<String>>,
) -> (BTreeMap<String, CommentScan>, FxHashSet<String>) {
    let enabled = match policy.enabled_languages() {
        Ok(list) => list,
        Err(_) => return (BTreeMap::new(), FxHashSet::default()),
    };
    let excludes: Vec<Regex> = config
        .exclude_paths
        .iter()
        .filter_map(|p| glob_to_regex(p).ok())
        .collect();
    let py_link_re = if config.options.link_prefix.is_empty() {
        None
    } else {
        Regex::new(&format!(
            r"^#\s*{}\s+(\S+)\s*$",
            regex::escape(&config.options.link_prefix)
        ))
        .ok()
    };
    let ts_link_re = if config.options.link_prefix.is_empty() {
        None
    } else {
        Regex::new(&format!(
            r"^\s*//\s*{}\s+(\S+)\s*$",
            regex::escape(&config.options.link_prefix)
        ))
        .ok()
    };
    let py_directives: Vec<Regex> = config
        .options
        .inline_directives
        .iter()
        .filter_map(|p| Regex::new(&format!("^(?:{p})$")).ok())
        .collect();
    let ts_directives = py_directives.clone();
    let doc_globs: Vec<Regex> = config
        .options
        .docstring_paths
        .iter()
        .filter_map(|p| glob_to_regex(p).ok())
        .collect();

    let mut all_files = FxHashSet::default();
    let mut py_selected = Vec::new();
    let mut ts_selected = Vec::new();

    if enabled.iter().any(|l| l == "python") {
        for path in universe.files_ending(&[".py"]) {
            if excludes.iter().any(|r| r.is_match(&path)) {
                continue;
            }
            all_files.insert(path.clone());
            if changed.is_none_or(|set| set.contains(&path)) {
                py_selected.push(path);
            }
        }
    }
    if enabled.iter().any(|l| l == "typescript") {
        for path in universe.files_ending(TS_COMMENT_EXTENSIONS) {
            if excludes.iter().any(|r| r.is_match(&path)) {
                continue;
            }
            all_files.insert(path.clone());
            if changed.is_none_or(|set| set.contains(&path)) {
                ts_selected.push(path);
            }
        }
    }

    let py_scans: Vec<(String, CommentScan)> = py_selected
        .par_iter()
        .map(|path| {
            let scan = scan_python_file(
                universe,
                path,
                &config.options,
                py_link_re.as_ref(),
                &py_directives,
                &doc_globs,
            );
            (path.clone(), scan)
        })
        .collect();
    let ts_scans: Vec<(String, CommentScan)> = ts_selected
        .par_iter()
        .map(|path| {
            let scan = scan_ts_file(universe, path, ts_link_re.as_ref(), &ts_directives);
            (path.clone(), scan)
        })
        .collect();

    let mut scans = BTreeMap::new();
    for (p, s) in py_scans.into_iter().chain(ts_scans) {
        scans.insert(p, s);
    }
    (scans, all_files)
}

fn read_baseline(
    universe: &Universe,
    baseline_path: &str,
) -> (Option<BTreeMap<String, usize>>, Vec<Diagnostic>) {
    if !universe.files.contains(baseline_path) {
        return (None, Vec::new());
    }
    let text = match universe.load_text(baseline_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                None,
                vec![Diagnostic::plain(
                    baseline_path,
                    1,
                    Code::PolicySyntax,
                    format!("invalid comment baseline JSON: {e}"),
                )],
            );
        }
    };
    let raw: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            return (
                None,
                vec![Diagnostic::plain(
                    baseline_path,
                    1,
                    Code::PolicySyntax,
                    format!("invalid comment baseline JSON: {e}"),
                )],
            );
        }
    };
    let Some(obj) = raw.as_object() else {
        return (
            None,
            vec![Diagnostic::plain(
                baseline_path,
                1,
                Code::PolicySyntax,
                "comment baseline must be a JSON object mapping paths to positive integers",
            )],
        );
    };
    let mut counts = BTreeMap::new();
    for (path, val) in obj {
        if !canonical_path(path) {
            return (
                None,
                vec![Diagnostic::plain(
                    baseline_path,
                    1,
                    Code::PolicySyntax,
                    format!(
                        "comment baseline key {} is not a canonical relative path",
                        py_repr(path)
                    ),
                )],
            );
        }
        let Some(n) = val.as_u64().filter(|&n| n >= 1) else {
            return (
                None,
                vec![Diagnostic::plain(
                    baseline_path,
                    1,
                    Code::PolicySyntax,
                    format!(
                        "comment baseline entry {} must be a positive integer, not {val}",
                        py_repr(path)
                    ),
                )],
            );
        };
        counts.insert(path.clone(), n as usize);
    }
    (Some(counts), Vec::new())
}

fn format_spans(scan: &CommentScan) -> String {
    scan.blocks
        .iter()
        .map(|b| {
            if b.end_line > b.line {
                format!("{}-{}", b.line, b.end_line)
            } else {
                b.line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn link_and_parse_diagnostics(
    universe: &Universe,
    scans: &BTreeMap<String, CommentScan>,
    link_prefix: &str,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (path, scan) in scans {
        for problem in &scan.problems {
            found.push(Diagnostic::plain(
                path,
                problem.line,
                problem.code,
                &problem.message,
            ));
        }
        for link in &scan.links {
            if !canonical_path(&link.target) || !universe.files.contains(&link.target) {
                found.push(Diagnostic::with_hints(
                    path,
                    link.line,
                    Code::BrokenCommentLink,
                    format!(
                        "{link_prefix} target {} is not a tracked regular file",
                        py_repr(&link.target)
                    ),
                    vec![
                        "point the link to an existing tracked file, or remove the link"
                            .to_string(),
                    ],
                ));
            }
        }
    }
    found
}

fn strict_diagnostics(
    universe: &Universe,
    config: &CommentsConfig,
    scans: &BTreeMap<String, CommentScan>,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for (path, scan) in scans {
        for block in &scan.blocks {
            let span = if block.end_line > block.line {
                format!("lines {}-{}", block.line, block.end_line)
            } else {
                format!("line {}", block.line)
            };
            found.push(Diagnostic::with_hints(
                path,
                block.line,
                Code::CodeComment,
                format!("disallowed {} ({span})", block.kind),
                vec!["remove the comment or replace it with a documentation link".to_string()],
            ));
        }
    }
    if !config.baseline.is_empty() && universe.files.contains(&config.baseline) {
        let (baseline, problems) = read_baseline(universe, &config.baseline);
        found.extend(problems);
        if baseline.is_some() {
            found.push(Diagnostic::with_hints(
                &config.baseline,
                1,
                Code::CommentRatchetStale,
                format!(
                    "{} is no longer needed when [comments] mode = \"strict\"",
                    config.baseline
                ),
                vec![format!(
                    "delete {} and remove [comments] baseline",
                    config.baseline
                )],
            ));
        }
    }
    found
}

fn ratchet_diagnostics(
    universe: &Universe,
    policy: &Policy,
    config: &CommentsConfig,
    scans: &BTreeMap<String, CommentScan>,
    all_files: &FxHashSet<String>,
    changed: Option<&FxHashSet<String>>,
) -> Vec<Diagnostic> {
    let (baseline_opt, problems) = read_baseline(universe, &config.baseline);
    if !problems.is_empty() {
        return problems;
    }
    let Some(baseline) = baseline_opt else {
        return vec![Diagnostic::with_hints(
            &config.baseline,
            1,
            Code::CommentRatchetStale,
            format!(
                "comment baseline {} does not exist",
                py_repr(&config.baseline)
            ),
            vec![format!(
                "run `python -m meizel comments record` to create {}",
                config.baseline
            )],
        )];
    };

    let mut found = Vec::new();
    for (path, scan) in scans {
        let actual = scan.blocks.len();
        let expected = baseline.get(path).copied().unwrap_or(0);
        if actual > expected {
            found.push(Diagnostic::with_hints(
                path,
                scan.blocks[0].line,
                Code::CodeComment,
                format!(
                    "{actual} comment block(s), baseline allows {expected} (blocks at lines {})",
                    format_spans(scan)
                ),
                vec![
                    "remove the added comment block(s), or link to documentation instead"
                        .to_string(),
                ],
            ));
        } else if actual < expected {
            found.push(Diagnostic::with_hints(
                path,
                1,
                Code::CommentRatchetStale,
                format!("{path} has {actual} comment block(s), baseline records {expected}"),
                vec!["run `python -m meizel comments prune` to tighten the baseline".to_string()],
            ));
        }
    }

    match changed {
        None => {
            for (path, expected) in &baseline {
                if !all_files.contains(path.as_str()) {
                    found.push(Diagnostic::with_hints(
                        &config.baseline,
                        1,
                        Code::CommentRatchetStale,
                        format!(
                            "{path} is recorded in {} ({expected}) but no longer exists",
                            config.baseline
                        ),
                        vec![
                            "run `python -m meizel comments prune` to tighten the baseline"
                                .to_string(),
                        ],
                    ));
                }
            }
            if baseline.is_empty() && scans.values().all(|s| s.blocks.is_empty()) {
                found.push(Diagnostic::with_hints(
                    POLICY,
                    policy.line_of("mode", Some("comments")),
                    Code::DebtPaid,
                    format!(
                        "[comments] {} is empty and 0 comment blocks remain",
                        config.baseline
                    ),
                    vec![
                        "upgrade [comments] mode = \"strict\" and delete the baseline file"
                            .to_string(),
                    ],
                ));
            }
        }
        Some(changed_set) => {
            let mut sorted_changed: Vec<&str> = changed_set.iter().map(String::as_str).collect();
            sorted_changed.sort();
            for path in sorted_changed {
                if let Some(&expected) = baseline.get(path)
                    && !all_files.contains(path)
                {
                    found.push(Diagnostic::with_hints(
                        &config.baseline,
                        1,
                        Code::CommentRatchetStale,
                        format!(
                            "{path} is recorded in {} ({expected}) but no longer exists",
                            config.baseline
                        ),
                        vec![
                            "run `python -m meizel comments prune` to tighten the baseline"
                                .to_string(),
                        ],
                    ));
                }
            }
        }
    }
    found
}

/// Full `[comments]` rule check (config validation, link check, baseline ratchet/strict).
pub fn check_comments_full(
    universe: &Universe,
    policy: &Policy,
    changed: Option<&FxHashSet<String>>,
) -> Vec<Diagnostic> {
    let (config, problems) = read_config(policy);
    if config.mode == "off" || !problems.is_empty() {
        return problems;
    }
    let (scans, all_files) = scan_files(universe, policy, &config, changed);
    let mut found = link_and_parse_diagnostics(universe, &scans, &config.options.link_prefix);
    if config.mode == "strict" {
        found.extend(strict_diagnostics(universe, &config, &scans));
    } else {
        found.extend(ratchet_diagnostics(
            universe, policy, &config, &scans, &all_files, changed,
        ));
    }
    found
}

fn render_baseline(counts: &BTreeMap<String, usize>) -> Result<String, String> {
    let json = serde_json::to_string_pretty(counts)
        .map_err(|e| format!("failed to serialize comment baseline: {e}"))?;
    Ok(format!("{json}\n"))
}

fn require_baseline_config(universe: &Universe) -> Result<(Policy, CommentsConfig), String> {
    let (policy, policy_problems) = load_policy(universe);
    if let Some(first) = policy_problems.first() {
        return Err(first.render());
    }
    let (config, config_problems) = read_config(&policy);
    if let Some(first) = config_problems.first() {
        return Err(first.render());
    }
    if config.baseline.is_empty() {
        return Err("[comments] baseline must be configured in meizel.policy.toml".to_string());
    }
    Ok((policy, config))
}

fn matches_prefix(path: &str, prefix: Option<&str>) -> bool {
    let Some(p) = prefix.filter(|s| !s.is_empty()) else {
        return true;
    };
    let cleaned = p.trim_end_matches('/');
    path == cleaned || path.starts_with(&format!("{cleaned}/"))
}

fn py_json_utf8(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel comments {record,prune,corpus}`.
pub fn run_comments(
    universe: &Universe,
    mode: &str,
    output_format: &str,
    path_prefix: Option<&str>,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    match mode {
        "record" => {
            let (policy, config) = require_baseline_config(universe)?;
            let (scans, _) = scan_files(universe, &policy, &config, None);
            let mut counts = BTreeMap::new();
            let mut total_blocks = 0usize;
            let mut total_links = 0usize;
            for (path, scan) in &scans {
                total_links += scan.links.len();
                if !scan.blocks.is_empty() {
                    total_blocks += scan.blocks.len();
                    counts.insert(path.clone(), scan.blocks.len());
                }
            }
            let content = render_baseline(&counts)?;
            universe
                .write_text(&config.baseline, &content)
                .map_err(|e| format!("{}: {e}", config.baseline))?;
            Ok((
                0,
                vec![format!(
                    "meizel: recorded {total_blocks} comment block(s) across {} file(s) ({} files scanned, {total_links} links) into {}",
                    counts.len(),
                    scans.len(),
                    config.baseline
                )],
                Vec::new(),
            ))
        }
        "prune" => {
            let (policy, config) = require_baseline_config(universe)?;
            let (baseline_opt, problems) = read_baseline(universe, &config.baseline);
            if let Some(first) = problems.first() {
                return Err(first.render());
            }
            let Some(baseline) = baseline_opt else {
                return Err(format!("{}: baseline file does not exist", config.baseline));
            };
            let (scans, _) = scan_files(universe, &policy, &config, None);
            let mut updated = BTreeMap::new();
            for (path, &old) in &baseline {
                let Some(scan) = scans.get(path) else {
                    continue;
                };
                let kept = old.min(scan.blocks.len());
                if kept >= 1 {
                    updated.insert(path.clone(), kept);
                }
            }
            let before_total: usize = baseline.values().sum();
            let after_total: usize = updated.values().sum();
            let content = render_baseline(&updated)?;
            universe
                .write_text(&config.baseline, &content)
                .map_err(|e| format!("{}: {e}", config.baseline))?;
            Ok((
                0,
                vec![format!(
                    "meizel: pruned {} from {before_total} to {after_total} comment block(s) ({} -> {} files)",
                    config.baseline,
                    baseline.len(),
                    updated.len()
                )],
                Vec::new(),
            ))
        }
        "corpus" => {
            let (policy, policy_problems) = load_policy(universe);
            if let Some(first) = policy_problems.first() {
                return Err(first.render());
            }
            let (config, config_problems) = read_config(&policy);
            if let Some(first) = config_problems.first() {
                return Err(first.render());
            }
            let (scans, _) = scan_files(universe, &policy, &config, None);
            let selected: Vec<(&str, &CommentScan)> = scans
                .iter()
                .filter(|(path, scan)| !scan.blocks.is_empty() && matches_prefix(path, path_prefix))
                .map(|(p, s)| (p.as_str(), s))
                .collect();

            let mut stdout = Vec::new();
            if output_format == "jsonl" {
                for (path, scan) in selected {
                    for block in &scan.blocks {
                        let lines_cnt = block.end_line - block.line + 1;
                        let chars_cnt = block.text.chars().count();
                        let encoded = format!(
                            "{{\"path\": {}, \"line\": {}, \"end_line\": {}, \"kind\": {}, \"lines\": {}, \"chars\": {}, \"text\": {}, \"raw_text\": {}}}",
                            py_json_utf8(path),
                            block.line,
                            block.end_line,
                            py_json_utf8(block.kind),
                            lines_cnt,
                            chars_cnt,
                            py_json_utf8(&block.text),
                            py_json_utf8(&block.raw_text),
                        );
                        stdout.push(encoded);
                    }
                }
                return Ok((0, stdout, Vec::new()));
            }

            let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
            let mut total_lines = 0usize;
            for (_, scan) in &selected {
                for block in &scan.blocks {
                    *by_kind.entry(block.kind).or_insert(0) += 1;
                    total_lines += block.end_line - block.line + 1;
                }
            }
            let total_blocks: usize = by_kind.values().sum();
            let kind_summary = by_kind
                .iter()
                .map(|(k, c)| format!("{k}: {c}"))
                .collect::<Vec<_>>()
                .join(", ");
            stdout.push(format!(
                "# Comment Corpus ({total_blocks} blocks across {} files, {total_lines} lines)",
                selected.len()
            ));
            if !kind_summary.is_empty() {
                stdout.push(format!("- By kind: {kind_summary}"));
            }
            for (path, scan) in selected {
                stdout.push(format!("\n## `{path}` ({} blocks)", scan.blocks.len()));
                for block in &scan.blocks {
                    let span = if block.end_line > block.line {
                        format!("L{}-L{}", block.line, block.end_line)
                    } else {
                        format!("L{}", block.line)
                    };
                    stdout.push(format!(
                        "- **{span}** (`{}`, {} chars):",
                        block.kind,
                        block.text.chars().count()
                    ));
                    for line in block.raw_text.lines() {
                        stdout.push(format!("  > {line}"));
                    }
                }
            }
            Ok((0, stdout, Vec::new()))
        }
        other => Err(format!("unknown comments mode: {other}")),
    }
}
