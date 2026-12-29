//! Statically visible path origins for the test dependency graph.
use std::collections::BTreeSet;

use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use rustc_hash::FxHashMap;

const PATH_TYPES: &[&str] = &["pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"];
const CWD_CALLS: &[&str] = &[
    "os.getcwd",
    "os.getcwdb",
    "os.path.abspath",
    "pathlib.Path.cwd",
    "pathlib.PosixPath.cwd",
    "pathlib.WindowsPath.cwd",
];
const PATH_METHODS: &[&str] = &[
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
    "open",
    "exists",
    "is_file",
    "is_dir",
    "is_symlink",
    "stat",
    "lstat",
    "resolve",
    "glob",
    "rglob",
    "iterdir",
];
const PATH_FUNCTIONS: &[&str] = &[
    "open",
    "builtins.open",
    "io.open",
    "os.open",
    "os.stat",
    "os.lstat",
    "os.listdir",
    "os.scandir",
    "os.walk",
    "os.access",
    "os.path.exists",
    "os.path.isfile",
    "os.path.isdir",
    "os.path.lexists",
    "os.path.realpath",
    "glob.glob",
    "glob.iglob",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
    "shutil.copytree",
    "shutil.copymode",
    "shutil.copystat",
    "sqlite3.connect",
];
const PATH_KEYWORDS: &[&str] = &[
    "file", "path", "filename", "pathname", "top", "src", "dst", "database",
];

#[derive(Clone)]
enum Origin {
    Unknown,
    Absolute,
    Relative(String),
    Repo(String),
    FileEscape,
    ProcCwd,
}

#[derive(Default)]
pub(super) struct Facts {
    pub(super) resources: BTreeSet<String>,
    pub(super) sites: BTreeSet<(usize, String)>,
    pub(super) imported_members: BTreeSet<String>,
}

fn dotted(expr: &ast::Expr) -> Option<String> {
    match expr {
        ast::Expr::Name(n) => Some(n.id.to_string()),
        ast::Expr::Attribute(a) => Some(format!("{}.{}", dotted(&a.value)?, a.attr)),
        _ => None,
    }
}

type Aliases = FxHashMap<String, String>;
type Bindings = FxHashMap<String, Origin>;

#[derive(Default)]
struct Imports {
    aliases: FxHashMap<String, BTreeSet<String>>,
}

impl<'a> Visitor<'a> for Imports {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Import(imp) => {
                for a in &imp.names {
                    let head = super::first_segment(a.name.as_str())
                        .split('.')
                        .next()
                        .unwrap_or("");
                    let local = a.asname.as_ref().map_or(head, |id| id.as_str());
                    let target = if a.asname.is_some() {
                        a.name.as_str()
                    } else {
                        head
                    };
                    self.aliases
                        .entry(local.to_string())
                        .or_default()
                        .insert(target.to_string());
                }
            }
            ast::Stmt::ImportFrom(imp) if imp.level == 0 => {
                if let Some(module) = &imp.module {
                    for a in &imp.names {
                        if a.name.as_str() != "*" {
                            let local = a.asname.as_ref().unwrap_or(&a.name);
                            self.aliases
                                .entry(local.to_string())
                                .or_default()
                                .insert(format!("{module}.{}", a.name));
                        }
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

fn canonical(expr: &ast::Expr, aliases: &Aliases) -> String {
    let Some(name) = dotted(expr) else {
        return String::new();
    };
    let (head, tail) = name
        .split_once('.')
        .map_or((name.as_str(), ""), |(head, tail)| (head, tail));
    match aliases.get(head) {
        Some(target) if !tail.is_empty() => format!("{target}.{tail}"),
        Some(target) => target.clone(),
        None if matches!(head, "Path" | "PosixPath" | "WindowsPath") => format!("pathlib.{name}"),
        None => name,
    }
}

fn literal(expr: &ast::Expr) -> Option<String> {
    match expr {
        ast::Expr::StringLiteral(s) => Some(s.value.to_str().to_string()),
        ast::Expr::BytesLiteral(s) => {
            Some(String::from_utf8_lossy(&s.value.bytes().collect::<Vec<_>>()).into_owned())
        }
        ast::Expr::FString(s) => {
            let mut prefix = String::new();
            for part in s.value.iter() {
                match part {
                    ast::FStringPart::Literal(value) => prefix.push_str(&value.value),
                    ast::FStringPart::FString(value) => {
                        for element in &value.elements {
                            match element {
                                ast::InterpolatedStringElement::Literal(text) => {
                                    prefix.push_str(&text.value)
                                }
                                ast::InterpolatedStringElement::Interpolation(_) => {
                                    return Some(prefix);
                                }
                            }
                        }
                    }
                }
            }
            Some(prefix)
        }
        _ => None,
    }
}

fn absolute(value: &str) -> bool {
    value.starts_with(['/', '\\'])
        || matches!(value.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}

fn source(value: String, complete: bool) -> Origin {
    for prefix in ["/proc/self/cwd", "/proc/thread-self/cwd"] {
        if value
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.starts_with('/') || (complete && tail.is_empty()))
        {
            return Origin::ProcCwd;
        }
    }
    if absolute(&value) {
        Origin::Absolute
    } else if value.is_empty()
        || (!complete && value.len() == 1 && value.as_bytes()[0].is_ascii_alphabetic())
    {
        Origin::Unknown
    } else {
        Origin::Relative(value)
    }
}

fn repo_parent(origin: Origin, count: Option<usize>) -> Origin {
    let Origin::Repo(path) = origin else {
        return if matches!(origin, Origin::ProcCwd) {
            Origin::Unknown
        } else {
            origin
        };
    };
    let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    match count.filter(|count| *count <= parts.len()) {
        Some(count) => Origin::Repo(parts[..parts.len() - count].join("/")),
        None => Origin::FileEscape,
    }
}

fn join(left: Origin, right: &ast::Expr) -> Origin {
    if let Origin::Repo(base) = left {
        if let ast::Expr::StringLiteral(text) = right {
            let suffix = text.value.to_str();
            if !absolute(suffix)
                && !suffix.contains('\\')
                && !suffix.split('/').any(|part| part == "..")
            {
                let kept: Vec<_> = std::iter::once(base.as_str())
                    .chain(suffix.split('/'))
                    .filter(|part| !matches!(*part, "" | "."))
                    .collect();
                return Origin::Repo(kept.join("/"));
            }
        }
        return Origin::FileEscape;
    }
    if !matches!(left, Origin::FileEscape)
        && let ast::Expr::StringLiteral(text) = right
        && absolute(text.value.to_str())
    {
        return source(text.value.to_str().to_string(), true);
    }
    left
}

struct FileMention<'a> {
    bindings: &'a Bindings,
    found: bool,
}

impl<'a> Visitor<'a> for FileMention<'_> {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Name(name) = expr {
            self.found |= name.id.as_str() == "__file__"
                || matches!(
                    self.bindings.get(name.id.as_str()),
                    Some(Origin::Repo(_) | Origin::FileEscape)
                );
        }
        if !self.found {
            walk_expr(self, expr);
        }
    }
}

fn mentions_file(expr: &ast::Expr, bindings: &Bindings) -> bool {
    let mut scan = FileMention {
        bindings,
        found: false,
    };
    scan.visit_expr(expr);
    scan.found
}

fn origin(expr: &ast::Expr, path: &str, aliases: &Aliases, bindings: &Bindings) -> Origin {
    if let ast::Expr::Name(n) = expr {
        if let Some(value) = bindings.get(n.id.as_str()) {
            return value.clone();
        }
        if n.id.as_str() == "__file__" {
            return Origin::Repo(path.to_string());
        }
    }
    if let Some(value) = literal(expr)
        && (!matches!(expr, ast::Expr::FString(_)) || !mentions_file(expr, bindings))
    {
        return source(value, !matches!(expr, ast::Expr::FString(_)));
    }
    match expr {
        ast::Expr::Named(n) => return origin(&n.value, path, aliases, bindings),
        ast::Expr::BinOp(b) if b.op == ast::Operator::Div => {
            return join(origin(&b.left, path, aliases, bindings), &b.right);
        }
        ast::Expr::Attribute(a) if a.attr.as_str() == "parent" => {
            return repo_parent(origin(&a.value, path, aliases, bindings), Some(1));
        }
        ast::Expr::Subscript(s) => {
            if let ast::Expr::Attribute(base) = &*s.value
                && base.attr.as_str() == "parents"
                && let ast::Expr::NumberLiteral(n) = &*s.slice
                && let ast::Number::Int(index) = &n.value
            {
                return repo_parent(
                    origin(&base.value, path, aliases, bindings),
                    index.as_usize().and_then(|n| n.checked_add(1)),
                );
            }
        }
        ast::Expr::Call(c) => {
            let name = canonical(&c.func, aliases);
            if PATH_TYPES.contains(&name.as_str()) && c.arguments.keywords.is_empty() {
                return match c.arguments.args.split_first() {
                    Some((first, rest)) => rest
                        .iter()
                        .fold(origin(first, path, aliases, bindings), join),
                    None => Origin::Relative(".".to_string()),
                };
            }
            if matches!(name.as_str(), "str" | "os.fspath" | "os.path.realpath")
                && let [arg] = c.arguments.args.as_ref()
            {
                return origin(arg, path, aliases, bindings);
            }
            if let ast::Expr::Attribute(a) = &*c.func
                && a.attr.as_str() == "resolve"
            {
                return origin(&a.value, path, aliases, bindings);
            }
            if let ast::Expr::Attribute(a) = &*c.func
                && a.attr.as_str() == "with_name"
                && let Some(name_arg @ ast::Expr::StringLiteral(s)) = argument(c, &["name"])
            {
                let name = s.value.to_str();
                if !matches!(name, "" | "." | "..")
                    && !absolute(name)
                    && !name.contains(['/', '\\'])
                {
                    let base = repo_parent(origin(&a.value, path, aliases, bindings), Some(1));
                    return join(base, name_arg);
                }
            }
        }
        _ => {}
    }
    if mentions_file(expr, bindings) {
        Origin::FileEscape
    } else {
        Origin::Unknown
    }
}

fn argument<'a>(call: &'a ast::ExprCall, names: &[&str]) -> Option<&'a ast::Expr> {
    call.arguments.args.first().or_else(|| {
        call.arguments
            .keywords
            .iter()
            .find(|k| k.arg.as_deref().is_some_and(|name| names.contains(&name)))
            .map(|k| &k.value)
    })
}

fn explicit<'a>(call: &'a ast::ExprCall, names: &[&str]) -> Option<&'a ast::Expr> {
    call.arguments
        .keywords
        .iter()
        .find(|k| {
            k.arg.as_deref().is_some_and(|name| names.contains(&name))
                && !matches!(&k.value, ast::Expr::NoneLiteral(_))
        })
        .map(|k| &k.value)
}

fn operands<'a>(call: &'a ast::ExprCall, name: &str) -> Vec<&'a ast::Expr> {
    if PATH_FUNCTIONS.contains(&name) {
        if matches!(name, "glob.glob" | "glob.iglob")
            && let Some(root) = explicit(call, &["root_dir"])
        {
            return vec![root];
        }
        let keywords = if name.starts_with("shutil.") {
            &["src"][..]
        } else {
            PATH_KEYWORDS
        };
        let mut paths: Vec<_> = argument(call, keywords).into_iter().collect();
        if name.starts_with("shutil.")
            && let Some(dst) = call
                .arguments
                .args
                .get(1)
                .or_else(|| explicit(call, &["dst"]))
            && !paths.iter().any(|p| std::ptr::eq(*p, dst))
        {
            paths.push(dst);
        }
        return paths;
    }
    if let ast::Expr::Attribute(a) = &*call.func
        && PATH_METHODS.contains(&a.attr.as_str())
    {
        return vec![&a.value];
    }
    Vec::new()
}

#[derive(Default)]
struct Writes(FxHashMap<String, usize>);

impl<'a> Visitor<'a> for Writes {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Name(n) = expr
            && n.ctx != ast::ExprContext::Load
        {
            *self.0.entry(n.id.to_string()).or_default() += 1;
        }
        walk_expr(self, expr);
    }
}

fn suite_bindings(
    body: &[ast::Stmt],
    path: &str,
    aliases: &Aliases,
    outer: &Bindings,
    parameters: Option<&ast::Parameters>,
) -> Bindings {
    let mut writes = Writes::default();
    for stmt in body {
        writes.visit_stmt(stmt);
    }
    let mut bindings = outer.clone();
    bindings.retain(|key, _| !writes.0.contains_key(key));
    if let Some(parameters) = parameters {
        for param in parameters.iter() {
            bindings.insert(param.name().to_string(), Origin::Unknown);
        }
    }
    for stmt in body {
        let (target, value) = match stmt {
            ast::Stmt::Assign(assign) if assign.targets.len() == 1 => {
                (&assign.targets[0], &*assign.value)
            }
            ast::Stmt::AnnAssign(assign) if assign.value.is_some() => {
                (&*assign.target, assign.value.as_deref().unwrap())
            }
            _ => continue,
        };
        if let ast::Expr::Name(name) = target
            && writes.0.get(name.id.as_str()) == Some(&1)
        {
            bindings.insert(name.id.to_string(), origin(value, path, aliases, &bindings));
        }
    }
    bindings
}

fn glob_resource(call: &ast::ExprCall, name: &str, method: &str, anchor: String) -> Option<String> {
    if matches!(name, "glob.glob" | "glob.iglob") && explicit(call, &["root_dir"]).is_none() {
        return Some(
            anchor
                .split('/')
                .take_while(|part| !part.contains(['*', '?', '[']))
                .collect::<Vec<_>>()
                .join("/"),
        );
    }
    if !matches!(method, "glob" | "rglob" | "iglob") && !matches!(name, "glob.glob" | "glob.iglob")
    {
        return Some(anchor);
    }
    match argument(call, &["pattern", "pathname"]) {
        Some(ast::Expr::StringLiteral(s)) => {
            let pattern = s.value.to_str();
            (!absolute(pattern)
                && !pattern.contains('\\')
                && !pattern.split('/').any(|p| p == ".."))
            .then_some(anchor)
        }
        None if !matches!(name, "glob.glob" | "glob.iglob") => Some(anchor),
        _ => None,
    }
}

fn explicit_path_base(call: &ast::ExprCall, name: &str, value: &str) -> bool {
    if name == "sqlite3.connect" {
        return value == ":memory:"
            || value.strip_prefix("file:").is_some_and(|uri| {
                let path = uri.split('?').next().unwrap_or("");
                matches!(path, "" | ":memory:") || absolute(path)
            });
    }
    matches!(
        name,
        "os.open" | "os.stat" | "os.lstat" | "os.access" | "glob.glob" | "glob.iglob"
    ) && explicit(call, &["dir_fd"]).is_some()
}

struct Scan<'a> {
    path: &'a str,
    line_index: &'a LineIndex,
    aliases: Aliases,
    bindings: Bindings,
    facts: Facts,
}

impl Scan<'_> {
    fn suite(&mut self, body: &[ast::Stmt], params: Option<&ast::Parameters>) {
        let bindings = suite_bindings(body, self.path, &self.aliases, &self.bindings, params);
        let outer = std::mem::replace(&mut self.bindings, bindings);
        for stmt in body {
            self.visit_stmt(stmt);
        }
        self.bindings = outer;
    }

    fn inspect_call(&mut self, call: &ast::ExprCall) {
        let name = canonical(&call.func, &self.aliases);
        let method = match &*call.func {
            ast::Expr::Attribute(attr) => attr.attr.as_str(),
            _ => "",
        };
        let line = self.line_index.line_index(call.range().start()).get();
        let mut site = |reason: &str| {
            self.facts.sites.insert((line, reason.to_string()));
        };
        if CWD_CALLS.contains(&name.as_str())
            || (matches!(name.as_str(), "os.listdir" | "os.scandir")
                && argument(call, PATH_KEYWORDS)
                    .is_none_or(|path| matches!(path, ast::Expr::NoneLiteral(_))))
        {
            site("current-working-directory");
        }
        if method == "enable_load_extension" || name == "sqlite3.enable_load_extension" {
            site("sqlite-load-extension");
        }
        if matches!(method, "execute" | "executemany" | "executescript")
            && let Some(ast::Expr::StringLiteral(sql)) = argument(call, &["sql", "sql_script"])
            && sql
                .value
                .to_str()
                .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                .any(|word| word.eq_ignore_ascii_case("attach"))
        {
            site("sqlite-attach");
        }
        for operand in operands(call, &name) {
            match origin(operand, self.path, &self.aliases, &self.bindings) {
                Origin::Repo(path) => {
                    if let Some(resource) = glob_resource(call, &name, method, path) {
                        self.facts.resources.insert(resource);
                    } else {
                        site("unresolved-file-anchor");
                    }
                }
                Origin::FileEscape => site("unresolved-file-anchor"),
                Origin::ProcCwd => site("proc-working-directory"),
                Origin::Relative(value) if !explicit_path_base(call, &name, &value) => {
                    site("relative-path")
                }
                _ => {}
            }
        }
    }
}

impl<'a> Visitor<'a> for Scan<'_> {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                for header in &f.decorator_list {
                    self.visit_expr(&header.expression);
                }
                if let Some(params) = &f.type_params {
                    self.visit_type_params(params);
                }
                self.visit_parameters(&f.parameters);
                if let Some(ret) = &f.returns {
                    self.visit_expr(ret);
                }
                self.suite(&f.body, Some(&f.parameters));
            }
            ast::Stmt::ClassDef(c) => {
                for header in &c.decorator_list {
                    self.visit_expr(&header.expression);
                }
                if let Some(params) = &c.type_params {
                    self.visit_type_params(params);
                }
                if let Some(args) = &c.arguments {
                    self.visit_arguments(args);
                }
                self.suite(&c.body, None);
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(c) = expr {
            self.inspect_call(c);
        }
        if matches!(expr, ast::Expr::Attribute(_))
            && let Some(name) = dotted(expr)
            && let Some((head, _)) = name.split_once('.')
            && self.aliases.contains_key(head)
        {
            self.facts
                .imported_members
                .insert(canonical(expr, &self.aliases));
            return;
        }
        walk_expr(self, expr);
    }
}

pub(super) fn scan(path: &str, line_index: &LineIndex, suite: &[ast::Stmt]) -> Facts {
    let mut visitor = Imports::default();
    for stmt in suite {
        visitor.visit_stmt(stmt);
    }
    let aliases = visitor
        .aliases
        .into_iter()
        .filter_map(|(name, targets)| {
            if targets.len() == 1 {
                Some((name, targets.into_iter().next()?))
            } else {
                None
            }
        })
        .collect();
    let mut scan = Scan {
        path,
        line_index,
        aliases,
        bindings: Bindings::default(),
        facts: Facts::default(),
    };
    scan.suite(suite, None);
    scan.facts
}
