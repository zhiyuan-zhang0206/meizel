use std::collections::BTreeSet;

use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::{parse_expression, parse_module};
use ruff_source_file::LineIndex;
use ruff_text_size::{Ranged, TextRange};
use rustc_hash::FxHashSet;

use crate::model::{
    AnyCollaboratorSite, Code, Fact, FactKind, FileScan, FixtureFunction, FixtureRequest,
    FixtureState, Language, Patch, Problem, PythonExtra, Restricted, Sources, TypeCastSite,
    is_test_file, is_test_path,
};
use crate::policy::Policy;
use crate::py_ambient::{
    AmbientRecorder, entropy_function_sites, is_counter_factory, is_loop_clock, value_wrapper,
    wrapper_clock,
};
use crate::py_purity::{
    PurityConfig, PurityState, path_annotated, record_attr_write, record_nested_patch,
    unparse_compact,
};
use crate::py_resolve::{
    ModuleContext, PythonModules, ScopeArena, absolute_base, dotted_chain, module_name_of_file,
    parameter_names,
};
use crate::tables::tables;

const TYPE_CHECKING_MESSAGE: &str = "`if TYPE_CHECKING:` is banned — import the real type at its light owner. Runtime type-hint introspection cannot resolve a type-only import; keep heavy construction in its factory rather than hiding its type. Why: this is an application, not a library: every dependency loads on the runtime path anyway, so the guard saves no work here and costs the annotations — the checker reads a type the running process never imported, and whoever guards here owns a type nothing outside the checker can produce. See docs/conventions/python-conventions.md (no `if TYPE_CHECKING:`).";
const OBJECT_OF: &str = "base.host.boundary.untyped.object_of";
const ENVIRONMENT: &str = "os.environ";
const REEXPORT_HOPS: usize = 6;

const STATIC_ARGV_LIST_AT: &[(&str, usize)] = &[
    ("subprocess.run", 0),
    ("subprocess.call", 0),
    ("subprocess.check_call", 0),
    ("subprocess.check_output", 0),
    ("subprocess.Popen", 0),
    ("os.execv", 1),
    ("os.execve", 1),
    ("os.execvp", 1),
    ("os.execvpe", 1),
    ("os.spawnv", 2),
    ("os.spawnve", 2),
    ("os.spawnvp", 2),
    ("os.spawnvpe", 2),
];
const ARGV_UNPACKED_FROM: &[(&str, usize)] = &[
    ("asyncio.create_subprocess_exec", 0),
    ("os.execl", 1),
    ("os.execle", 1),
    ("os.execlp", 1),
    ("os.execlpe", 1),
    ("os.spawnl", 2),
    ("os.spawnle", 2),
    ("os.spawnlp", 2),
    ("os.spawnlpe", 2),
];
const RESTRICTED_REFS: &[(&str, &str)] = &[
    ("importlib.import_module", "importlib.import_module"),
    ("runpy.run_module", "runpy.run_module"),
    ("runpy.run_path", "runpy.run_path"),
    (
        "importlib.util.spec_from_file_location",
        "importlib.util.spec_from_file_location",
    ),
    ("builtins.__import__", "__import__"),
    ("builtins.exec", "exec of source text"),
    ("builtins.compile", "compile of source text"),
];
const ATTRIBUTE_BUILTINS: &[&str] = &["getattr", "hasattr", "setattr", "delattr"];
const BUILTIN_REFS: &[&str] = &["__import__", "exec", "compile"];
const SYS_MODULES_METHODS: &[&str] = &["setdefault", "pop", "update"];
const SHELL_CALLS: &[&str] = &[
    "subprocess.run",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "os.system",
    "os.popen",
    "asyncio.create_subprocess_shell",
];
const PATCH_CALLS: &[(&str, &str)] = &[
    ("unittest.mock.patch", "patch"),
    ("unittest.mock.patch.object", "object"),
    ("unittest.mock.patch.multiple", "multiple"),
    ("unittest.mock.patch.dict", "dict"),
];
const MONKEYPATCH_METHODS: &[&str] = &[
    "setattr", "delattr", "setitem", "delitem", "setenv", "delenv",
];
const PATCH_OPTIONS: &[&str] = &["spec", "create", "spec_set", "autospec", "new_callable"];
const FIXTURE_DECORATORS: &[&str] = &["pytest.fixture", "pytest_asyncio.fixture"];
const PARAMETRIZE: &str = "pytest.mark.parametrize";
const FLAGS_WITH_VALUE: &[&str] = &["-X", "-W"];

pub fn type_checking_message() -> &'static str {
    TYPE_CHECKING_MESSAGE
}

pub struct ScannerShared {
    pub purity_cfg: PurityConfig,
    pub argv_wrappers: FxHashSet<String>,
    pub injected_sites: FxHashSet<String>,
    import_in_source_re: Regex,
    shell_python_c_re: Regex,
    interpreter_re: Regex,
}

impl ScannerShared {
    pub fn from_policy(policy: &Policy) -> Self {
        Self {
            purity_cfg: PurityConfig::from_policy(policy),
            argv_wrappers: policy
                .names("python-commands", "argv-wrappers")
                .into_iter()
                .collect(),
            injected_sites: policy
                .reasons("injected-calls", "sites")
                .into_keys()
                .collect(),
            import_in_source_re: Regex::new(
                r#"(?m)(?:^|[;\n("'])[ \t]*(?:from|import)[ \t]+([A-Za-z_]\w*)"#,
            )
            .unwrap(),
            shell_python_c_re: Regex::new(r"\bpython[\d.]*\s+(?:-\S+\s+)*-c\s").unwrap(),
            interpreter_re: Regex::new(r"^python(3(\.\d+)?)?$").unwrap(),
        }
    }
}

fn const_str(expr: Option<&ast::Expr>) -> Option<&str> {
    match expr? {
        ast::Expr::StringLiteral(sl) => Some(sl.value.to_str()),
        _ => None,
    }
}

fn normalize_posix(parts: &[&str]) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for &p in parts {
        if p.is_empty() || p == "." {
            continue;
        }
        stack.push(p);
    }
    if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

fn join_posix(left: &str, right: &str) -> String {
    if right.starts_with('/') {
        let parts: Vec<&str> = right.split('/').collect();
        return format!("/{}", normalize_posix(&parts));
    }
    let mut parts: Vec<&str> = if left == "." {
        Vec::new()
    } else {
        left.split('/').collect()
    };
    parts.extend(right.split('/'));
    normalize_posix(&parts)
}

fn posix_parent(path: &str) -> String {
    if path == "." || path.is_empty() {
        return ".".to_string();
    }
    match path.rsplit_once('/') {
        Some((p, _)) if !p.is_empty() => p.to_string(),
        Some(_) => "/".to_string(),
        None => ".".to_string(),
    }
}

fn posix_with_name(path: &str, name: &str) -> Option<String> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    if file_name.is_empty() || file_name == "." {
        return None;
    }
    let p = posix_parent(path);
    Some(join_posix(&p, name))
}

fn posix_parents(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = path.to_string();
    loop {
        let parent = posix_parent(&cur);
        if parent == cur {
            break;
        }
        out.push(parent.clone());
        cur = parent;
    }
    out
}

pub fn scan_python_source(
    modules: &PythonModules<'_>,
    path: &str,
    source: &str,
    sources: &Sources,
    shared: &ScannerShared,
) -> Result<FileScan, String> {
    scan_python_source_with_deps(modules, path, source, sources, shared).map(|(scan, _)| scan)
}

pub fn scan_python_source_with_deps(
    modules: &PythonModules<'_>,
    path: &str,
    source: &str,
    sources: &Sources,
    shared: &ScannerShared,
) -> Result<(FileScan, Vec<String>), String> {
    let parsed = parse_module(source).map_err(|e| {
        let li = LineIndex::from_source_text(source);
        let line = li.line_index(e.location.start()).get();
        format!("{path}:{line}: cannot parse: {}", e.error)
    })?;
    let line_index = LineIndex::from_source_text(source);
    let suite = parsed.suite();
    let walrus = source.contains(":=");
    let ctx = modules.context(path).with_dep_tracking();
    let package: Vec<String> = match path.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').map(|s| s.to_string()).collect(),
        None => Vec::new(),
    };

    let mut arena = ScopeArena::new(&ctx.aliases);
    let root_scope = arena.push(None, false);
    let pkg_refs: Vec<&str> = package.iter().map(|s| s.as_str()).collect();
    arena.collect_scope(root_scope, suite, &pkg_refs, walrus);
    let imported: BTreeSet<String> = arena.scopes[root_scope].imports.keys().cloned().collect();

    let test_file = is_test_file(path);
    let records_ambient = !(test_file || is_test_path(path));
    let module_defs: FxHashSet<String> = suite
        .iter()
        .filter_map(|s| match s {
            ast::Stmt::FunctionDef(f) => Some(f.name.to_string()),
            _ => None,
        })
        .collect();
    let mut purity = PurityState::new(&shared.purity_cfg, path);
    purity.mark_annotations(suite);

    let mut scanner = PyScanner {
        ctx,
        path,
        source,
        suite,
        line_index: &line_index,
        package,
        walrus,
        shared,
        arena,
        scope: root_scope,
        facts: Vec::new(),
        problems: Vec::new(),
        restricted: Vec::new(),
        patches: Vec::new(),
        purity,
        ambient: AmbientRecorder::new(sources),
        sources,
        fixtures: FixtureState::default(),
        imported,
        test_file,
        records_ambient,
        records_type_casts: records_ambient,
        module_name: module_name_of_file(path),
        module_defs,
        fn_depth: 0,
        qualnames: Vec::new(),
        type_casts: Vec::new(),
        any_collaborators: Vec::new(),
        type_checking: Vec::new(),
        injected: Vec::new(),
        entropy_scopes: Vec::new(),
        entropy_marked: vec![false],
        entropy_wrappers: Vec::new(),
    };
    scanner.run();

    let declared: BTreeSet<&String> = shared
        .injected_sites
        .iter()
        .filter(|s| s.starts_with(&format!("{path}#")))
        .collect();
    let used: FxHashSet<&String> = scanner.injected.iter().collect();
    for site in declared {
        if !used.contains(site) {
            scanner.problems.push(Problem {
                line: 1,
                code: Code::StaleApproval,
                message: format!(
                    "[injected-calls.sites] {} approves no injected call at that function",
                    crate::model::py_repr(site)
                ),
            });
        }
    }

    // Deduplicate facts preserving insertion order (matches dict.fromkeys)
    let mut seen_facts = FxHashSet::default();
    let mut unique_facts = Vec::with_capacity(scanner.facts.len());
    for f in std::mem::take(&mut scanner.facts) {
        if seen_facts.insert(f.clone()) {
            unique_facts.push(f);
        }
    }

    let mut problems = std::mem::take(&mut scanner.problems);
    problems.extend(scanner.ambient.unjudged_problems());
    let ambient = scanner.ambient.finish();
    let enum_subsets = scanner.purity.finalize_subsets();
    let entropy = scanner.entropy_finish();

    let deps = scanner.ctx.take_bindings_deps();
    Ok((
        FileScan {
            path: path.to_string(),
            language: Language::Python,
            facts: unique_facts,
            restricted: scanner.restricted,
            patches: scanner.patches,
            problems,
            purity: scanner.purity.items,
            enum_subsets,
            ambient,
            type_casts: scanner.type_casts,
            any_collaborators: scanner.any_collaborators,
            injected: scanner.injected,
            python: Some(PythonExtra {
                fixtures: scanner.fixtures,
                imported: scanner.imported,
                entropy,
                type_checking: scanner.type_checking,
            }),
        },
        deps,
    ))
}

fn header_line(
    source: &str,
    line_index: &LineIndex,
    range_start: ruff_text_size::TextSize,
    decorators: &[ast::Decorator],
) -> usize {
    let Some(last) = decorators.last() else {
        return line_index.line_index(range_start).get();
    };
    let bytes = source.as_bytes();
    let mut pos = last.range.end().to_usize().min(bytes.len());
    // Advance past the remainder of the last decorator's line.
    while pos < bytes.len() && bytes[pos] != b'\n' {
        pos += 1;
    }
    if pos < bytes.len() {
        pos += 1;
    }
    // Skip blank lines and comment-only lines until the def/async def/class line.
    while pos < bytes.len() {
        let mut line_end = pos;
        while line_end < bytes.len() && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let trimmed = source[pos..line_end].trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            break;
        }
        pos = (line_end + 1).min(bytes.len());
    }
    line_index
        .line_index(ruff_text_size::TextSize::new(pos as u32))
        .get()
}

struct PyScanner<'a, 'u> {
    ctx: ModuleContext<'a, 'u>,
    path: &'a str,
    source: &'a str,
    suite: &'a [ast::Stmt],
    line_index: &'a LineIndex,
    package: Vec<String>,
    walrus: bool,
    shared: &'a ScannerShared,
    arena: ScopeArena,
    scope: usize,
    facts: Vec<Fact>,
    problems: Vec<Problem>,
    restricted: Vec<Restricted>,
    patches: Vec<Patch>,
    purity: PurityState<'a>,
    ambient: AmbientRecorder<'a>,
    sources: &'a Sources,
    fixtures: FixtureState,
    imported: BTreeSet<String>,
    test_file: bool,
    records_ambient: bool,
    records_type_casts: bool,
    module_name: String,
    module_defs: FxHashSet<String>,
    fn_depth: usize,
    qualnames: Vec<String>,
    type_casts: Vec<TypeCastSite>,
    any_collaborators: Vec<AnyCollaboratorSite>,
    type_checking: Vec<usize>,
    injected: Vec<String>,
    entropy_scopes: Vec<(Vec<ast::Stmt>, usize)>,
    entropy_marked: Vec<bool>,
    entropy_wrappers: Vec<(String, usize)>,
}

impl<'a, 'u> PyScanner<'a, 'u> {
    fn line_of(&self, pos: ruff_text_size::TextSize) -> usize {
        self.line_index.line_index(pos).get()
    }

    fn col_of(&self, pos: ruff_text_size::TextSize) -> usize {
        let offset = pos.to_usize();
        let line_start = self
            .line_index
            .line_start(self.line_index.line_index(pos), self.source)
            .to_usize();
        offset.saturating_sub(line_start)
    }

    fn run(&mut self) {
        for stmt in self.suite {
            self.visit_stmt(stmt);
        }
        self.purity.record_module(self.suite, self.line_index);
    }

    fn pkg_refs(&self) -> Vec<&str> {
        self.package.iter().map(|s| s.as_str()).collect()
    }

    fn dotted(&self, expr: &ast::Expr) -> Option<String> {
        dotted_in(&self.arena, self.scope, expr)
    }

    fn module_file(&self, expr: &ast::Expr) -> Option<String> {
        let d = self.dotted(expr)?;
        if !self.ctx.is_first_party_name(&d) {
            return None;
        }
        self.ctx.resolve_module(&d)?.file
    }

    fn add_fact(
        &mut self,
        dst: String,
        line: usize,
        kind: FactKind,
        names: Vec<String>,
        detail: String,
    ) {
        self.facts.push(Fact {
            src: self.path.to_string(),
            dst,
            line,
            kind,
            names,
            detail,
        });
    }

    fn add_problem(&mut self, line: usize, message: String, code: Code) {
        self.problems.push(Problem {
            line,
            code,
            message,
        });
    }

    fn add_restricted(&mut self, line: usize, form: &str, detail: &str) {
        self.restricted.push(Restricted {
            line,
            form: form.to_string(),
            detail: detail.to_string(),
        });
    }

    fn records_value(&self, range: TextRange) -> bool {
        self.records_ambient && !self.purity.annotation_ranges.contains(&range)
    }

    fn visit_stmt(&mut self, stmt: &ast::Stmt) {
        match stmt {
            ast::Stmt::If(i) => {
                if matches!(&*i.test, ast::Expr::Name(_) | ast::Expr::Attribute(_))
                    && self.dotted(&i.test).as_deref() == Some("typing.TYPE_CHECKING")
                {
                    self.type_checking.push(self.line_of(i.range.start()));
                }
                self.visit_expr(&i.test);
                for s in &i.body {
                    self.visit_stmt(s);
                }
                for clause in &i.elif_else_clauses {
                    if let Some(ref t) = clause.test {
                        self.visit_expr(t);
                    }
                    for s in &clause.body {
                        self.visit_stmt(s);
                    }
                }
            }
            ast::Stmt::Import(imp) => {
                let line = self.line_of(imp.range.start());
                for alias in &imp.names {
                    if !self.ctx.is_first_party_name(alias.name.as_str()) {
                        continue;
                    }
                    match self.ctx.resolve_module(alias.name.as_str()) {
                        None => self.add_problem(
                            line,
                            format!("`import {}` names no tracked module", alias.name),
                            Code::UnresolvedImport,
                        ),
                        Some(m) => {
                            if let Some(file) = m.file {
                                self.add_fact(
                                    file,
                                    line,
                                    FactKind::Import,
                                    Vec::new(),
                                    format!("import {}", alias.name),
                                );
                            }
                        }
                    }
                }
                self.purity.record_import(imp, line, &self.ctx);
            }
            ast::Stmt::ImportFrom(imp) => {
                let line = self.line_of(imp.range.start());
                let pkg = self.pkg_refs();
                match absolute_base(imp, &pkg) {
                    None => self.add_problem(
                        line,
                        format!(
                            "relative import leaves the repository: from {}{} import ...",
                            ".".repeat(imp.level as usize),
                            imp.module.as_deref().unwrap_or("")
                        ),
                        Code::UnresolvedImport,
                    ),
                    Some(base) => {
                        if imp.level > 0 || self.ctx.is_first_party_name(&base) {
                            let detail = format!(
                                "from {}{} import ...",
                                ".".repeat(imp.level as usize),
                                imp.module.as_deref().unwrap_or("")
                            );
                            for alias in &imp.names {
                                let name = alias.name.as_str();
                                if name != "*" {
                                    let cand = if base.is_empty() {
                                        name.to_string()
                                    } else {
                                        format!("{base}.{name}")
                                    };
                                    if let Some(sub) = self.ctx.resolve_module(&cand) {
                                        if let Some(file) = sub.file {
                                            self.add_fact(
                                                file,
                                                line,
                                                FactKind::Import,
                                                Vec::new(),
                                                detail.clone(),
                                            );
                                        }
                                        continue;
                                    }
                                }
                                let owner = if base.is_empty() {
                                    None
                                } else {
                                    self.ctx.resolve_module(&base)
                                };
                                match owner.and_then(|m| m.file) {
                                    None => self.add_problem(
                                        line,
                                        format!(
                                            "`{}{name}` names no tracked module or package door",
                                            detail.strip_suffix("...").unwrap_or(&detail)
                                        ),
                                        Code::UnresolvedImport,
                                    ),
                                    Some(file) => self.add_fact(
                                        file,
                                        line,
                                        FactKind::Import,
                                        vec![name.to_string()],
                                        detail.clone(),
                                    ),
                                }
                            }
                        }
                        if self.records_ambient {
                            for alias in &imp.names {
                                let full = if base.is_empty() {
                                    alias.name.to_string()
                                } else {
                                    format!("{base}.{}", alias.name)
                                };
                                let canon = self.ctx.canonical_name(&full);
                                self.ambient.imported(&canon, line);
                            }
                        }
                    }
                }
                self.purity.record_import_from(imp, line, &self.ctx);
            }
            ast::Stmt::FunctionDef(f) => self.visit_function(f),
            ast::Stmt::ClassDef(c) => self.visit_class(c),
            ast::Stmt::TypeAlias(ta) => {
                let outer = self.scope;
                let tps = ta
                    .type_params
                    .as_ref()
                    .map(|tp| tp.type_params.as_slice())
                    .unwrap_or(&[]);
                self.scope = self.arena.annotation_scope(outer, tps);
                self.visit_expr(&ta.value);
                self.scope = outer;
            }
            ast::Stmt::Assign(a) => {
                let line = self.line_of(a.range.start());
                let targets: Vec<&ast::Expr> = a.targets.iter().collect();
                self.stores(&targets, line, "assignment");
                self.purity
                    .record_assign(&targets, Some(&a.value), None, &|e| {
                        dotted_in(&self.arena, self.scope, e)
                    });
                let at_module = self.arena.scopes[self.scope].parent.is_none();
                if at_module
                    && a.targets.iter().any(
                        |t| matches!(t, ast::Expr::Name(n) if n.id.as_str() == "pytest_plugins"),
                    )
                {
                    match plugin_names(&a.value) {
                        None => {
                            self.add_restricted(line, "pytest_plugins that is not a literal", "")
                        }
                        Some(names) => {
                            for name in names {
                                self.fixtures.plugins.push((name.clone(), line));
                                if self.ctx.is_first_party_name(&name)
                                    && let Some(file) =
                                        self.ctx.resolve_module(&name).and_then(|m| m.file)
                                {
                                    self.add_fact(
                                        file,
                                        line,
                                        FactKind::Plugin,
                                        Vec::new(),
                                        format!("pytest_plugins {name}"),
                                    );
                                }
                            }
                        }
                    }
                }
                for t in &a.targets {
                    self.visit_expr(t);
                }
                self.visit_expr(&a.value);
            }
            ast::Stmt::AnnAssign(a) => {
                let line = self.line_of(a.range.start());
                if a.value.is_some() {
                    self.stores(&[&a.target], line, "assignment");
                }
                self.purity.record_assign(
                    &[&a.target],
                    a.value.as_deref(),
                    Some(&a.annotation),
                    &|e| dotted_in(&self.arena, self.scope, e),
                );
                if self.arena.scopes[self.scope].is_class
                    && let ast::Expr::Name(n) = &*a.target
                {
                    self.record_any_collaborator(
                        &a.annotation,
                        &self.qualnames.join("."),
                        n.id.as_str(),
                        "class-field",
                    );
                }
                self.visit_expr(&a.target);
                self.visit_expr(&a.annotation);
                if let Some(ref v) = a.value {
                    self.visit_expr(v);
                }
            }
            ast::Stmt::AugAssign(a) => {
                let line = self.line_of(a.range.start());
                self.stores(&[&a.target], line, "assignment");
                self.visit_expr(&a.target);
                self.visit_expr(&a.value);
            }
            ast::Stmt::Delete(d) => {
                let line = self.line_of(d.range.start());
                let targets: Vec<&ast::Expr> = d.targets.iter().collect();
                self.stores(&targets, line, "del");
                for t in &d.targets {
                    self.visit_expr(t);
                }
            }
            ast::Stmt::For(f) => {
                self.purity.record_loop(&f.target, &f.iter, &|e| {
                    dotted_in(&self.arena, self.scope, e)
                });
                self.visit_expr(&f.target);
                self.visit_expr(&f.iter);
                for s in &f.body {
                    self.visit_stmt(s);
                }
                for s in &f.orelse {
                    self.visit_stmt(s);
                }
            }
            ast::Stmt::Expr(e) if !matches!(&*e.value, ast::Expr::StringLiteral(_)) => {
                self.visit_expr(&e.value);
            }
            ast::Stmt::Return(r) => {
                if let Some(ref v) = r.value {
                    self.visit_expr(v);
                }
            }
            ast::Stmt::While(w) => {
                self.visit_expr(&w.test);
                for s in &w.body {
                    self.visit_stmt(s);
                }
                for s in &w.orelse {
                    self.visit_stmt(s);
                }
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    self.visit_expr(&item.context_expr);
                    if let Some(ref ov) = item.optional_vars {
                        self.visit_expr(ov);
                    }
                }
                for s in &w.body {
                    self.visit_stmt(s);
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
                for c in &m.cases {
                    if let Some(ref g) = c.guard {
                        self.visit_expr(g);
                    }
                    for s in &c.body {
                        self.visit_stmt(s);
                    }
                }
            }
            ast::Stmt::Assert(a) => {
                self.visit_expr(&a.test);
                if let Some(ref msg) = a.msg {
                    self.visit_expr(msg);
                }
            }
            ast::Stmt::Raise(r) => {
                if let Some(ref exc) = r.exc {
                    self.visit_expr(exc);
                }
                if let Some(ref cause) = r.cause {
                    self.visit_expr(cause);
                }
            }
            _ => {}
        }
    }

    fn visit_expr(&mut self, expr: &ast::Expr) {
        match expr {
            ast::Expr::Name(n) => {
                if matches!(n.ctx, ast::ExprContext::Load) {
                    let line = self.line_of(n.range.start());
                    let (origin, bound) = self.arena.find(self.scope, n.id.as_str());
                    if let Some(ref orig) = origin {
                        if let Some((_, form)) =
                            RESTRICTED_REFS.iter().find(|&&(k, _)| k == orig.as_str())
                        {
                            self.add_restricted(line, form, "");
                        }
                    } else if !bound && BUILTIN_REFS.contains(&n.id.as_str()) {
                        let key = format!("builtins.{}", n.id);
                        if let Some((_, form)) =
                            RESTRICTED_REFS.iter().find(|&&(k, _)| k == key.as_str())
                        {
                            self.add_restricted(line, form, "");
                        }
                    }
                    self.purity.record_env_access(origin.as_deref(), line);
                    let unshadowed_open = n.id.as_str() == "open" && origin.is_none() && !bound;
                    self.purity.record_reference(
                        expr,
                        line,
                        origin.as_deref(),
                        &|e| dotted_in(&self.arena, self.scope, e),
                        unshadowed_open,
                    );
                    if self.records_value(n.range) {
                        if let Some(ref orig) = origin {
                            self.ambient.used(orig, orig, line);
                        } else if n.id.as_str() == "input" && !bound {
                            self.ambient.used("builtins.input", "builtins.input", line);
                        }
                    }
                }
            }
            ast::Expr::Attribute(a) => {
                let line = self.line_of(a.range.start());
                let Some((base, attrs)) = dotted_chain(expr) else {
                    self.purity.record_reference(
                        expr,
                        line,
                        None,
                        &|e| dotted_in(&self.arena, self.scope, e),
                        false,
                    );
                    self.visit_expr(&a.value);
                    return;
                };
                let (origin, _) = self.arena.find(self.scope, base);
                let Some(origin) = origin else {
                    self.purity.record_reference(
                        expr,
                        line,
                        None,
                        &|e| dotted_in(&self.arena, self.scope, e),
                        false,
                    );
                    return;
                };
                // restricted_attribute
                let mut parts = vec![origin.as_str()];
                parts.extend_from_slice(&attrs);
                for end in 1..=parts.len() {
                    let p = parts[..end].join(".");
                    if let Some((_, form)) = RESTRICTED_REFS.iter().find(|&&(k, _)| k == p.as_str())
                    {
                        self.add_restricted(line, form, "");
                    }
                }
                // module_uses
                self.module_uses(&origin, &attrs, line);
                let full = if attrs.is_empty() {
                    origin.clone()
                } else {
                    format!("{origin}.{}", attrs.join("."))
                };
                self.purity.record_env_access(Some(&full), line);
                self.purity.record_reference(
                    expr,
                    line,
                    Some(&full),
                    &|e| dotted_in(&self.arena, self.scope, e),
                    false,
                );
                if self.records_value(a.range) {
                    self.ambient.used(&full, &origin, line);
                }
            }
            ast::Expr::Call(c) => {
                let line = self.line_of(c.range_start);
                let callee = self.dotted(&c.func);
                if self.records_type_casts && callee.as_deref() == Some("typing.cast") {
                    self.type_casts.push(TypeCastSite {
                        line,
                        column: self.col_of(c.range_start),
                        qualname: if self.qualnames.is_empty() {
                            "<module>".to_string()
                        } else {
                            self.qualnames.join(".")
                        },
                    });
                }
                if self.records_ambient {
                    let eff = callee.clone().or_else(|| self.local_callee(&c.func));
                    let loop_clk = is_loop_clock(c, &|e| self.dotted(e));
                    self.ambient.called(eff.as_deref(), c, line, loop_clk);
                    if eff.as_deref() == Some(OBJECT_OF)
                        && let Some(reader) = c.arguments.args.first()
                        && matches!(reader, ast::Expr::Name(_) | ast::Expr::Attribute(_))
                    {
                        let r_callee = self.dotted(reader).or_else(|| self.local_callee(reader));
                        let synthetic = ast::ExprCall {
                            node_index: ast::AtomicNodeIndex::NONE,
                            range_start: c.range_start,
                            func: Box::new(reader.clone()),
                            arguments: ast::Arguments {
                                node_index: ast::AtomicNodeIndex::NONE,
                                range: c.arguments.range,
                                args: c.arguments.args[1..].to_vec().into_boxed_slice(),
                                keywords: c.arguments.keywords.clone(),
                            },
                        };
                        self.ambient
                            .called(r_callee.as_deref(), &synthetic, line, false);
                    }
                }
                // entropy_touch
                let t = tables();
                let is_ent = callee
                    .as_deref()
                    .is_some_and(|cs| t.interval_clocks.contains(cs))
                    || is_loop_clock(c, &|e| self.dotted(e))
                    || (callee.is_none()
                        && matches!(&*c.func, ast::Expr::Name(n) if matches!(n.id.as_str(), "id" | "next")));
                if is_ent && let Some(last) = self.entropy_marked.last_mut() {
                    *last = true;
                }
                self.patch_forms(c, callee.as_deref(), line);
                self.attribute_name_call(c, line);
                self.spawn_call(callee.as_deref(), c, line);
                self.record_fixture_call(c, callee.as_deref(), line);
                let unshadowed_open = matches!(&*c.func, ast::Expr::Name(n) if n.id.as_str() == "open")
                    && {
                        let (o, b) = self.arena.find(self.scope, "open");
                        o.is_none() && !b
                    };
                let injected = self.injected_site(c);
                self.purity.record_call(
                    c,
                    line,
                    callee.as_deref(),
                    &|e| dotted_in(&self.arena, self.scope, e),
                    unshadowed_open,
                    injected,
                );
                self.visit_expr(&c.func);
                for a in &c.arguments.args {
                    self.visit_expr(a);
                }
                for kw in &c.arguments.keywords {
                    self.visit_expr(&kw.value);
                }
            }
            ast::Expr::Subscript(s) => {
                let line = self.line_of(s.range.start());
                if matches!(s.ctx, ast::ExprContext::Store | ast::ExprContext::Del)
                    && self.dotted(&s.value).as_deref() == Some("sys.modules")
                {
                    self.fake_module(&s.slice, line);
                }
                self.visit_expr(&s.value);
                self.visit_expr(&s.slice);
            }
            ast::Expr::Compare(comp) => {
                let line = self.line_of(comp.range.start());
                self.purity.record_enum_subsets(comp, line);
                self.visit_expr(&comp.left);
                for c in &comp.comparators {
                    self.visit_expr(c);
                }
            }
            ast::Expr::List(l) => {
                let line = self.line_of(l.range.start());
                self.interpreter_command(&l.elts, line, Some(false));
                for e in &l.elts {
                    self.visit_expr(e);
                }
            }
            ast::Expr::Tuple(t) => {
                let line = self.line_of(t.range.start());
                self.interpreter_command(&t.elts, line, Some(false));
                for e in &t.elts {
                    self.visit_expr(e);
                }
            }
            ast::Expr::Lambda(l) => {
                if let Some(ref p) = l.parameters {
                    for d in p.iter().filter_map(|x| x.default()) {
                        self.visit_expr(d);
                    }
                }
                let cp = self.arena.closure_parent(self.scope);
                let inner = self.arena.push(cp, false);
                if let Some(ref p) = l.parameters {
                    for name in parameter_names(p) {
                        self.arena.scopes[inner].shadowed.insert(name);
                    }
                }
                let outer = self.scope;
                self.scope = inner;
                self.qualnames.push("<lambda>".to_string());
                self.visit_expr(&l.body);
                self.qualnames.pop();
                self.scope = outer;
            }
            ast::Expr::ListComp(c) => self.visit_comp(&c.generators, "<listcomp>", &[&c.elt]),
            ast::Expr::SetComp(c) => self.visit_comp(&c.generators, "<setcomp>", &[&c.elt]),
            ast::Expr::DictComp(c) => {
                if let Some(ref k) = c.key {
                    self.visit_comp(&c.generators, "<dictcomp>", &[k, &c.value]);
                } else {
                    self.visit_comp(&c.generators, "<dictcomp>", &[&c.value]);
                }
            }
            ast::Expr::Generator(c) => self.visit_comp(&c.generators, "<genexpr>", &[&c.elt]),
            ast::Expr::BoolOp(b) => {
                for v in &b.values {
                    self.visit_expr(v);
                }
            }
            ast::Expr::Named(n) => {
                self.visit_expr(&n.target);
                self.visit_expr(&n.value);
            }
            ast::Expr::BinOp(b) => {
                self.visit_expr(&b.left);
                self.visit_expr(&b.right);
            }
            ast::Expr::UnaryOp(u) => self.visit_expr(&u.operand),
            ast::Expr::If(i) => {
                self.visit_expr(&i.test);
                self.visit_expr(&i.body);
                self.visit_expr(&i.orelse);
            }
            ast::Expr::Dict(d) => {
                for it in &d.items {
                    if let Some(ref k) = it.key {
                        self.visit_expr(k);
                    }
                    self.visit_expr(&it.value);
                }
            }
            ast::Expr::Set(s) => {
                for e in &s.elts {
                    self.visit_expr(e);
                }
            }
            ast::Expr::Await(a) => self.visit_expr(&a.value),
            ast::Expr::Yield(y) => {
                if let Some(ref v) = y.value {
                    self.visit_expr(v);
                }
            }
            ast::Expr::YieldFrom(y) => self.visit_expr(&y.value),
            ast::Expr::FString(fs) => {
                for p in fs.value.elements() {
                    if let ast::InterpolatedStringElement::Interpolation(fe) = p {
                        self.visit_expr(&fe.expression);
                    }
                }
            }
            ast::Expr::Starred(s) => self.visit_expr(&s.value),
            ast::Expr::Slice(s) => {
                if let Some(ref l) = s.lower {
                    self.visit_expr(l);
                }
                if let Some(ref u) = s.upper {
                    self.visit_expr(u);
                }
                if let Some(ref st) = s.step {
                    self.visit_expr(st);
                }
            }
            _ => {}
        }
    }

    fn visit_comp(&mut self, generators: &[ast::Comprehension], name: &str, tails: &[&ast::Expr]) {
        if let Some(first) = generators.first() {
            self.visit_expr(&first.iter);
        }
        let cp = self.arena.closure_parent(self.scope);
        let inner = self.arena.push(cp, false);
        for g in generators {
            self.arena.bind_target(inner, &g.target);
            self.purity.record_loop(&g.target, &g.iter, &|e| {
                dotted_in(&self.arena, self.scope, e)
            });
        }
        let outer = self.scope;
        self.scope = inner;
        self.qualnames.push(name.to_string());
        for (idx, g) in generators.iter().enumerate() {
            if idx > 0 {
                self.visit_expr(&g.iter);
            }
            self.visit_expr(&g.target);
            for cond in &g.ifs {
                self.visit_expr(cond);
            }
        }
        for t in tails {
            self.visit_expr(t);
        }
        self.qualnames.pop();
        self.scope = outer;
    }

    fn visit_function(&mut self, f: &ast::StmtFunctionDef) {
        let line = header_line(
            self.source,
            self.line_index,
            f.range.start(),
            &f.decorator_list,
        );

        // forwarding_method
        if self.arena.scopes[self.scope].is_class {
            if matches!(f.name.as_str(), "__getattr__" | "__getattribute__") {
                self.add_restricted(line, "class __getattr__", "");
            }
        } else if self.fn_depth == 0 && f.name.as_str() == "__getattr__" {
            self.add_restricted(line, "module __getattr__", "");
        }

        for d in &f.decorator_list {
            self.visit_expr(&d.expression);
        }
        for def in f.parameters.iter().filter_map(|x| x.default()) {
            self.visit_expr(def);
        }

        let outer = self.scope;
        let tps = f
            .type_params
            .as_ref()
            .map(|tp| tp.type_params.as_slice())
            .unwrap_or(&[]);
        let ann_scope = self.arena.annotation_scope(outer, tps);

        // annotations + any_collaborators
        self.scope = ann_scope;
        let mut qn = self.qualnames.clone();
        qn.push(f.name.to_string());
        let qualname = qn.join(".");
        for p in f.parameters.iter() {
            if let Some(ann) = p.annotation() {
                self.record_any_collaborator(ann, &qualname, p.name().as_str(), "parameter");
                self.visit_expr(ann);
            }
        }
        if let Some(ref ret) = f.returns {
            self.record_any_collaborator(ret, &qualname, "return", "return");
            self.visit_expr(ret);
        }
        self.scope = outer;

        // fixture_scan
        let is_top = self.fn_depth == 0;
        let top_non_class = is_top && !self.arena.scopes[outer].is_class;
        self.record_fixture_function(f, line, is_top);
        self.purity.record_function(f, line, top_non_class);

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
        let pkg_owned = self.package.clone();
        let pkg: Vec<&str> = pkg_owned.iter().map(|s| s.as_str()).collect();
        self.arena.collect_scope(inner, &f.body, &pkg, self.walrus);
        for pname in parameter_names(&f.parameters) {
            self.arena.scopes[inner].shadowed.insert(pname);
        }

        self.fn_depth += 1;
        let top_level = self.fn_depth == 1 && !self.arena.scopes[outer].is_class;
        let is_method = self.fn_depth == 1 && self.arena.scopes[outer].is_class;
        self.ambient.enter(f, top_level, self.line_index);
        self.qualnames.push(f.name.to_string());
        self.entropy_marked.push(false);
        self.scope = inner;
        for s in &f.body {
            self.visit_stmt(s);
        }
        let clock = if self.records_ambient && (top_level || is_method) {
            wrapper_clock(f, &|e| self.dotted(e), is_method)
        } else {
            None
        };
        let marked = self.entropy_marked.pop().unwrap_or(false);
        if self.records_ambient {
            if marked && !matches!(f.name.as_str(), "__repr__" | "__str__") {
                self.entropy_scopes
                    .push((f.body.iter().cloned().collect(), inner));
            }
            if clock.is_some() && f.name.starts_with('_') {
                self.entropy_wrappers.push((f.name.to_string(), line));
            }
        }
        self.scope = outer;
        self.qualnames.pop();
        self.ambient.leave(top_level && clock.is_some());
        self.fn_depth -= 1;
    }

    fn visit_class(&mut self, c: &ast::StmtClassDef) {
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
        self.record_test_subclass(c);
        if let Some(ref args) = c.arguments {
            for b in &args.args {
                self.visit_expr(b);
            }
            for kw in &args.keywords {
                self.visit_expr(&kw.value);
            }
        }
        self.scope = outer;
        let line = header_line(
            self.source,
            self.line_index,
            c.range.start(),
            &c.decorator_list,
        );
        self.purity
            .record_class(c, line, &|e| dotted_in(&self.arena, self.scope, e));
        let cp = self.arena.closure_parent(ann_scope);
        let inner = self.arena.push(cp, true);
        let pkg_owned: Vec<String> = self.package.clone();
        let pkg: Vec<&str> = pkg_owned.iter().map(|s| s.as_str()).collect();
        self.arena.collect_scope(inner, &c.body, &pkg, self.walrus);
        self.qualnames.push(c.name.to_string());
        self.scope = inner;
        for s in &c.body {
            self.visit_stmt(s);
        }
        self.scope = outer;
        self.qualnames.pop();
    }

    fn record_any_collaborator(&mut self, ann: &ast::Expr, qualname: &str, slot: &str, role: &str) {
        if !self.records_type_casts {
            return;
        }
        if self.is_any_annotation(ann) {
            self.any_collaborators.push(AnyCollaboratorSite {
                line: self.line_of(ann.range().start()),
                column: self.col_of(ann.range().start()),
                qualname: qualname.to_string(),
                slot: slot.to_string(),
                role: role.to_string(),
            });
        }
    }

    fn is_any_annotation(&self, expr: &ast::Expr) -> bool {
        let owned: Option<ast::Expr> = if let ast::Expr::StringLiteral(sl) = expr {
            parse_expression(sl.value.to_str())
                .ok()
                .map(|p| *p.into_syntax().body)
        } else {
            None
        };
        let target = owned.as_ref().unwrap_or(expr);
        self.contains_typing_any(target)
    }

    fn contains_typing_any(&self, expr: &ast::Expr) -> bool {
        match expr {
            ast::Expr::Name(_) | ast::Expr::Attribute(_) => {
                self.dotted(expr).as_deref() == Some("typing.Any")
            }
            ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::BitOr) => {
                self.contains_typing_any(&b.left) || self.contains_typing_any(&b.right)
            }
            ast::Expr::Subscript(s) => {
                if !matches!(&*s.value, ast::Expr::Name(_) | ast::Expr::Attribute(_)) {
                    return false;
                }
                match self.dotted(&s.value).as_deref() {
                    Some("typing.Optional") => self.contains_typing_any(&s.slice),
                    Some("typing.Union") => match &*s.slice {
                        ast::Expr::Tuple(t) => t.elts.iter().any(|e| self.contains_typing_any(e)),
                        other => self.contains_typing_any(other),
                    },
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn module_uses(&mut self, origin: &str, attrs: &[&str], line: usize) {
        if !self.ctx.is_first_party_name(origin) {
            return;
        }
        let mut module = self.ctx.resolve_module(origin);
        let mut current = origin.to_string();
        for attr in attrs {
            let Some(m) = module else {
                return;
            };
            let next = format!("{current}.{attr}");
            match self.ctx.resolve_module(&next) {
                None => {
                    if let Some(file) = m.file {
                        self.add_fact(
                            file,
                            line,
                            FactKind::Attribute,
                            vec![(*attr).to_string()],
                            next,
                        );
                    }
                    return;
                }
                Some(deeper) => {
                    if let Some(ref file) = deeper.file {
                        self.add_fact(
                            file.clone(),
                            line,
                            FactKind::Attribute,
                            Vec::new(),
                            next.clone(),
                        );
                    }
                    current = next;
                    module = Some(deeper);
                }
            }
        }
    }

    fn local_callee(&self, func: &ast::Expr) -> Option<String> {
        let ast::Expr::Name(n) = func else {
            return None;
        };
        if !self.module_defs.contains(n.id.as_str()) {
            return None;
        }
        let target = if self.module_name.is_empty() {
            n.id.to_string()
        } else {
            format!("{}.{}", self.module_name, n.id)
        };
        if !self.sources.unless.contains_key(&target) {
            return None;
        }
        let mut sc = self.scope;
        while let Some(p) = self.arena.scopes[sc].parent {
            if self.arena.scopes[sc].shadowed.contains(n.id.as_str())
                || self.arena.scopes[sc].imports.contains_key(n.id.as_str())
            {
                return None;
            }
            sc = p;
        }
        Some(target)
    }

    fn injected_site(&mut self, call: &ast::ExprCall) -> bool {
        let ast::Expr::Attribute(a) = &*call.func else {
            return false;
        };
        let ast::Expr::Name(n) = &*a.value else {
            return false;
        };
        let site = format!(
            "{}#{}#{}.{}",
            self.path,
            self.qualnames.join("."),
            n.id,
            a.attr
        );
        let Some(ann) = self.arena.scopes[self.scope].parameters.get(n.id.as_str()) else {
            return false;
        };
        if !self.shared.injected_sites.contains(&site) {
            return false;
        }
        if path_annotated(ann.as_ref()) {
            return false;
        }
        self.injected.push(site);
        true
    }

    fn stores(&mut self, targets: &[&ast::Expr], line: usize, form: &str) {
        for &target in targets {
            match target {
                ast::Expr::Tuple(t) => {
                    let es: Vec<&ast::Expr> = t.elts.iter().collect();
                    self.stores(&es, line, form);
                }
                ast::Expr::List(l) => {
                    let es: Vec<&ast::Expr> = l.elts.iter().collect();
                    self.stores(&es, line, form);
                }
                ast::Expr::Starred(s) => self.stores(&[&s.value], line, form),
                ast::Expr::Attribute(a) => {
                    self.written(&a.value, &[a.attr.as_str()], line, form);
                    record_attr_write(&mut self.purity.items, a, line);
                }
                ast::Expr::Subscript(s) => self.dict_write(s, line),
                _ => {}
            }
        }
    }

    fn dict_write(&mut self, target: &ast::ExprSubscript, line: usize) {
        let owner = match &*target.value {
            ast::Expr::Attribute(a) if a.attr.as_str() == "__dict__" => Some(&*a.value),
            ast::Expr::Call(c)
                if matches!(&*c.func, ast::Expr::Name(n) if n.id.as_str() == "vars")
                    && !c.arguments.args.is_empty() =>
            {
                Some(&c.arguments.args[0])
            }
            _ => None,
        };
        if let Some(o) = owner {
            let names: Vec<&str> = const_str(Some(&target.slice)).into_iter().collect();
            self.written(o, &names, line, "__dict__ write");
        }
    }

    fn is_imported_patch_target(&self, dotted: &str, name: &str) -> bool {
        if name.is_empty() || !self.ctx.is_first_party_name(dotted) {
            return false;
        }
        let Some(m) = self.ctx.resolve_module(dotted) else {
            return false;
        };
        let Some(file) = m.file.as_deref() else {
            return false;
        };
        if file == self.path
            || self
                .ctx
                .resolve_module(&format!("{dotted}.{name}"))
                .is_some()
        {
            return false;
        }
        self.ctx.module_bindings(file).is_imported_binding(name)
    }

    fn patch_code(&self, dotted: &str) -> Code {
        if dotted == ENVIRONMENT || dotted.starts_with("os.environ.") {
            return Code::EnvPatch;
        }
        if self.ctx.is_first_party_name(dotted) {
            return Code::FirstPartyPatch;
        }
        let top = dotted.split('.').next().unwrap_or(dotted);
        if tables().stdlib_modules.contains(top) {
            Code::StdlibPatch
        } else {
            Code::ThirdPartyPatch
        }
    }

    fn written(&mut self, owner: &ast::Expr, names: &[&str], line: usize, form: &str) {
        let Some(dotted) = self.dotted(owner) else {
            return;
        };
        if self.ctx.is_first_party_name(&dotted)
            && self
                .ctx
                .resolve_module(&dotted)
                .and_then(|m| m.file)
                .as_deref()
                == Some(self.path)
        {
            return;
        }
        let iter_names: Vec<&str> = if names.is_empty() {
            vec![""]
        } else {
            names.to_vec()
        };
        for name in iter_names {
            let target = if name.is_empty() {
                dotted.clone()
            } else {
                format!("{dotted}.{name}")
            };
            let imported = self.is_imported_patch_target(&dotted, name);
            let code = self.patch_code(&dotted);
            self.patches.push(Patch {
                line,
                form: form.to_string(),
                target,
                code,
                imported,
            });
        }
        self.require_target(owner, names, line, form);
    }

    fn require_target(&mut self, owner: &ast::Expr, names: &[&str], line: usize, form: &str) {
        let Some(dotted) = self.dotted(owner) else {
            return;
        };
        if !self.ctx.is_first_party_name(&dotted) {
            return;
        }
        let Some(file) = self.ctx.resolve_module(&dotted).and_then(|m| m.file) else {
            return;
        };
        if file == self.path {
            return;
        }
        let bindings = self.ctx.module_bindings(&file);
        for name in names {
            if bindings.provides(name)
                || self
                    .ctx
                    .resolve_module(&format!("{dotted}.{name}"))
                    .is_some()
            {
                continue;
            }
            self.add_problem(
                line,
                format!(
                    "{form} on {dotted}.{name}: {file} binds no `{name}`, so the write changes a name nothing in the module reads; patch a name the code under test looks up, or inject the dependency"
                ),
                Code::MissingPatchTarget,
            );
        }
    }

    fn record_test_subclass(&mut self, c: &ast::StmtClassDef) {
        if !(self.test_file || is_test_path(self.path)) {
            return;
        }
        let methods: Vec<(String, usize)> = c
            .body
            .iter()
            .filter_map(|s| match s {
                ast::Stmt::FunctionDef(f)
                    if !(f.name.starts_with("__") && f.name.ends_with("__")) =>
                {
                    Some((
                        f.name.to_string(),
                        header_line(
                            self.source,
                            self.line_index,
                            f.range.start(),
                            &f.decorator_list,
                        ),
                    ))
                }
                _ => None,
            })
            .collect();
        if methods.is_empty() {
            return;
        }
        let Some(ref args) = c.arguments else {
            return;
        };
        for base in &args.args {
            let target = match base {
                ast::Expr::Subscript(s) => &*s.value,
                other => other,
            };
            let Some(dotted) = self.dotted(target) else {
                continue;
            };
            let Some(info) = self
                .ctx
                .modules
                .find_class(&dotted, REEXPORT_HOPS, &self.ctx)
            else {
                continue;
            };
            if info.abstract_
                || info.file == self.path
                || is_test_path(&info.file)
                || is_test_file(&info.file)
            {
                continue;
            }
            let inherited = self.ctx.modules.overridable_methods(&info, &self.ctx);
            for (mname, mline) in &methods {
                if inherited.contains(mname) {
                    self.patches.push(Patch {
                        line: *mline,
                        form: "subclass".to_string(),
                        target: format!("{}.{}.{mname}", info.module, info.name),
                        code: Code::TestSubclassOverride,
                        imported: false,
                    });
                }
            }
        }
    }

    fn patch_forms(&mut self, call: &ast::ExprCall, callee: Option<&str>, line: usize) {
        if let Some(c) = callee
            && let Some(&(_, kind)) = PATCH_CALLS.iter().find(|&&(k, _)| k == c)
        {
            self.patch_call(call, kind, line);
            return;
        }
        if is_monkeypatch(&call.func) {
            self.monkeypatch_call(call, line);
            return;
        }
        if let ast::Expr::Name(n) = &*call.func
            && matches!(n.id.as_str(), "setattr" | "delattr")
            && !call.arguments.args.is_empty()
            && {
                let (o, b) = self.arena.find(self.scope, n.id.as_str());
                o.is_none() && !b
            }
        {
            let name: Vec<&str> = const_str(call.arguments.args.get(1)).into_iter().collect();
            self.written(&call.arguments.args[0], &name, line, n.id.as_str());
            return;
        }
        if let ast::Expr::Attribute(a) = &*call.func
            && SYS_MODULES_METHODS.contains(&a.attr.as_str())
            && self.dotted(&a.value).as_deref() == Some("sys.modules")
        {
            if call.arguments.args.is_empty() {
                for kw in &call.arguments.keywords {
                    if let Some(ref arg) = kw.arg
                        && self.ctx.is_first_party_name(arg.as_str())
                    {
                        self.add_restricted(
                            line,
                            "sys.modules write of a first-party module",
                            arg.as_str(),
                        );
                    }
                }
            } else {
                let first = &call.arguments.args[0];
                if let ast::Expr::Dict(d) = first {
                    for it in &d.items {
                        if let Some(ref k) = it.key {
                            self.fake_module(k, line);
                        }
                    }
                } else {
                    self.fake_module(first, line);
                }
            }
            return;
        }
        if let Some(c) = callee
            && SHELL_CALLS.contains(&c)
            && let Some(text) = const_str(call.arguments.args.first())
            && self.shared.shell_python_c_re.is_match(text)
        {
            self.check_source(text, line);
        }
    }

    fn patch_call(&mut self, call: &ast::ExprCall, kind: &str, line: usize) {
        let first = call.arguments.args.first();
        let form = if kind == "patch" {
            "patch".to_string()
        } else {
            format!("patch.{kind}")
        };
        if kind == "patch" || const_str(first).is_some() {
            let names = patched_names(call, kind);
            let nrefs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            self.string_target(first, line, &form, &nrefs);
            if kind != "dict" {
                record_nested_patch(
                    &mut self.purity.items,
                    first,
                    nrefs.first().copied(),
                    line,
                    &form,
                    false,
                );
            } else {
                self.patched_sys_modules(call, line);
            }
        } else if kind == "dict" {
            self.patched_sys_modules(call, line);
            if let Some(f) = first {
                self.record_patch(f, &[], line, &form);
            }
        } else if let Some(f) = first
            && matches!(kind, "object" | "multiple")
        {
            let names = patched_names(call, kind);
            let nrefs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
            if let Some(mod_file) = self.module_file(f) {
                self.add_fact(mod_file, line, FactKind::Patch, names.clone(), form.clone());
            }
            self.record_patch(f, &nrefs, line, &form);
            self.require_target(f, &nrefs, line, &form);
            let is_mod = self.module_file(f).is_some()
                || self.dotted(f).is_some_and(|d| self.imported.contains(&d));
            record_nested_patch(
                &mut self.purity.items,
                Some(f),
                nrefs.first().copied(),
                line,
                &form,
                is_mod,
            );
        }
    }

    fn monkeypatch_call(&mut self, call: &ast::ExprCall, line: usize) {
        if call.arguments.args.is_empty() {
            return;
        }
        let ast::Expr::Attribute(a) = &*call.func else {
            return;
        };
        let method = a.attr.as_str();
        let form = format!("monkeypatch.{method}");
        // record_raising_false
        if method == "setattr"
            && call.arguments.keywords.iter().any(|k| {
                k.arg.as_deref() == Some("raising")
                    && matches!(&k.value, ast::Expr::BooleanLiteral(b) if !b.value)
            })
        {
            let first = &call.arguments.args[0];
            let target = self.string_value(first, 0).unwrap_or_else(|| {
                let base = self
                    .dotted(first)
                    .unwrap_or_else(|| unparse_compact(first).chars().take(80).collect());
                match const_str(call.arguments.args.get(1)) {
                    Some(n) => format!("{base}.{n}"),
                    None => base,
                }
            });
            self.patches.push(Patch {
                line,
                form: form.clone(),
                target,
                code: Code::PatchRaisingFalse,
                imported: false,
            });
        }

        if method == "setenv" || method == "delenv" {
            let target = match const_str(Some(&call.arguments.args[0])) {
                Some(name) => format!("{ENVIRONMENT}.{name}"),
                None => ENVIRONMENT.to_string(),
            };
            self.patches.push(Patch {
                line,
                form,
                target,
                code: Code::EnvPatch,
                imported: false,
            });
        } else if method == "setitem" || method == "delitem" {
            let target = &call.arguments.args[0];
            if self.dotted(target).as_deref() == Some("sys.modules") {
                if let Some(k) = call.arguments.args.get(1) {
                    self.fake_module(k, line);
                }
            } else if self.dotted(target).as_deref() == Some(ENVIRONMENT) {
                let t = match const_str(call.arguments.args.get(1)) {
                    Some(name) => format!("{ENVIRONMENT}.{name}"),
                    None => ENVIRONMENT.to_string(),
                };
                self.patches.push(Patch {
                    line,
                    form,
                    target: t,
                    code: Code::EnvPatch,
                    imported: false,
                });
            }
        } else if const_str(Some(&call.arguments.args[0])).is_some() {
            let name: Vec<&str> = const_str(call.arguments.args.get(1)).into_iter().collect();
            self.string_target(Some(&call.arguments.args[0]), line, &form, &name);
            record_nested_patch(
                &mut self.purity.items,
                Some(&call.arguments.args[0]),
                name.first().copied(),
                line,
                &form,
                false,
            );
        } else {
            let first = &call.arguments.args[0];
            let name = const_str(call.arguments.args.get(1));
            let names: Vec<&str> = name.into_iter().collect();
            if let Some(mod_file) = self.module_file(first) {
                self.add_fact(
                    mod_file,
                    line,
                    FactKind::Patch,
                    name.map(|n| vec![n.to_string()]).unwrap_or_default(),
                    "monkeypatch".to_string(),
                );
            }
            self.record_patch(first, &names, line, &form);
            self.require_target(first, &names, line, &form);
            let is_mod = self.module_file(first).is_some()
                || self
                    .dotted(first)
                    .is_some_and(|d| self.imported.contains(&d));
            record_nested_patch(
                &mut self.purity.items,
                Some(first),
                name,
                line,
                &form,
                is_mod,
            );
        }
    }

    fn record_patch(&mut self, target: &ast::Expr, names: &[&str], line: usize, form: &str) {
        let dotted = self.dotted(target);
        let code = match &dotted {
            None => Code::UnresolvedPatch,
            Some(d) => self.patch_code(d),
        };
        let base = dotted
            .clone()
            .unwrap_or_else(|| unparse_compact(target).chars().take(80).collect());
        let iter_names: Vec<&str> = if names.is_empty() {
            vec![""]
        } else {
            names.to_vec()
        };
        for n in iter_names {
            let imported = dotted
                .as_deref()
                .is_some_and(|d| self.is_imported_patch_target(d, n));
            let full = if n.is_empty() {
                base.clone()
            } else {
                format!("{base}.{n}")
            };
            self.patches.push(Patch {
                line,
                form: form.to_string(),
                target: full,
                code,
                imported,
            });
        }
    }

    fn string_target(
        &mut self,
        target: Option<&ast::Expr>,
        line: usize,
        form: &str,
        names: &[&str],
    ) {
        let text = target.and_then(|t| self.string_value(t, 0));
        match text {
            None => self.add_restricted(line, "string patch target", ""),
            Some(ref s) if self.ctx.is_first_party_name(s) => {
                self.add_restricted(line, "string patch target", s);
            }
            Some(s) => {
                let code = self.patch_code(&s);
                let iter_names: Vec<&str> = if names.is_empty() {
                    vec![""]
                } else {
                    names.to_vec()
                };
                for n in iter_names {
                    let full = if n.is_empty() {
                        s.clone()
                    } else {
                        format!("{s}.{n}")
                    };
                    self.patches.push(Patch {
                        line,
                        form: form.to_string(),
                        target: full,
                        code,
                        imported: false,
                    });
                }
            }
        }
    }

    fn fake_module(&mut self, key: &ast::Expr, line: usize) {
        if let Some(text) = const_str(Some(key))
            && self.ctx.is_first_party_name(text)
        {
            self.add_restricted(line, "sys.modules write of a first-party module", text);
        }
    }

    fn patched_sys_modules(&mut self, call: &ast::ExprCall, line: usize) {
        let Some(first) = call.arguments.args.first() else {
            return;
        };
        if self.dotted(first).as_deref() != Some("sys.modules")
            && const_str(Some(first)) != Some("sys.modules")
        {
            return;
        }
        if let Some(ast::Expr::Dict(d)) = call.arguments.args.get(1) {
            for it in &d.items {
                if let Some(ref k) = it.key {
                    self.fake_module(k, line);
                }
            }
        }
        for kw in &call.arguments.keywords {
            if let Some(ref arg) = kw.arg
                && self.ctx.is_first_party_name(arg.as_str())
            {
                self.add_restricted(
                    line,
                    "sys.modules write of a first-party module",
                    arg.as_str(),
                );
            }
        }
    }

    fn check_source(&mut self, text: &str, line: usize) {
        if self
            .shared
            .import_in_source_re
            .captures_iter(text)
            .any(|cap| self.ctx.is_first_party_name(&cap[1]))
        {
            self.add_restricted(line, "python -c source that imports first-party code", "");
        }
    }

    fn is_attribute_builtin(&self, func: &ast::Expr) -> bool {
        let origin = if let ast::Expr::Name(n) = func {
            let (o, b) = self.arena.find(self.scope, n.id.as_str());
            if o.is_none() {
                return !b && ATTRIBUTE_BUILTINS.contains(&n.id.as_str());
            }
            o
        } else {
            self.dotted(func)
        };
        origin
            .as_deref()
            .and_then(|o| o.strip_prefix("builtins."))
            .is_some_and(|n| ATTRIBUTE_BUILTINS.contains(&n))
    }

    fn attribute_name_call(&mut self, call: &ast::ExprCall, line: usize) {
        let rest: &[ast::Expr] = if self.is_attribute_builtin(&call.func) {
            &call.arguments.args
        } else {
            let Some(pos) = call.arguments.args.iter().position(|arg| {
                matches!(arg, ast::Expr::Name(_) | ast::Expr::Attribute(_))
                    && self.is_attribute_builtin(arg)
            }) else {
                return;
            };
            &call.arguments.args[pos + 1..]
        };
        let spread = rest
            .iter()
            .take(2)
            .any(|a| matches!(a, ast::Expr::Starred(_)));
        if spread || (rest.len() >= 2 && self.stated_name(&rest[1], 0).is_none()) {
            self.add_restricted(line, "dynamic attribute name", "");
        }
    }

    fn stated_name(&self, expr: &ast::Expr, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match expr {
            ast::Expr::StringLiteral(s) => Some(s.value.to_str().to_string()),
            ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add) => {
                let l = self.stated_name(&b.left, depth + 1)?;
                let r = self.stated_name(&b.right, depth + 1)?;
                Some(format!("{l}{r}"))
            }
            ast::Expr::Name(n) => {
                if let Some(val) = self.arena.constant(self.scope, n.id.as_str())
                    && let Some(s) = self.stated_name(val, depth + 1)
                {
                    return Some(s);
                }
                let origin = self.dotted(expr)?;
                if self.ctx.is_first_party_name(&origin) {
                    return self.module_string(&origin, REEXPORT_HOPS);
                }
                None
            }
            ast::Expr::Attribute(_) => {
                let origin = self.dotted(expr)?;
                if self.ctx.is_first_party_name(&origin) {
                    return self.module_string(&origin, REEXPORT_HOPS);
                }
                None
            }
            _ => None,
        }
    }

    fn module_string(&self, dotted: &str, hops: usize) -> Option<String> {
        if hops == 0 {
            return None;
        }
        let (owner, name) = dotted.rsplit_once('.')?;
        let file = self.ctx.resolve_module(owner)?.file?;
        let read = self.ctx.module_bindings(&file);
        if let Some((_, val)) = read.strings.iter().find(|(n, _)| n == name) {
            return Some(val.clone());
        }
        if read.defined.contains(name) {
            return None;
        }
        let origin = read
            .reexports
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| o.as_str())?;
        if origin == dotted {
            return None;
        }
        self.module_string(origin, hops - 1)
    }

    fn string_value(&self, expr: &ast::Expr, depth: usize) -> Option<String> {
        if depth > 8 {
            return None;
        }
        match expr {
            ast::Expr::StringLiteral(s) => Some(s.value.to_str().to_string()),
            ast::Expr::FString(fs) => {
                let mut out = String::new();
                for el in fs.value.elements() {
                    match el {
                        ast::InterpolatedStringElement::Literal(l) => {
                            out.push_str(l.value.as_ref())
                        }
                        ast::InterpolatedStringElement::Interpolation(_) => out.push_str("{}"),
                    }
                }
                Some(out)
            }
            ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add) => {
                let l = self.string_value(&b.left, depth + 1)?;
                let r = self.string_value(&b.right, depth + 1)?;
                Some(format!("{l}{r}"))
            }
            ast::Expr::Name(n) => {
                let val = self.arena.constant(self.scope, n.id.as_str())?;
                self.string_value(val, depth + 1)
            }
            _ => None,
        }
    }

    // --- Python commands ---

    fn spawn_call(&mut self, callee: Option<&str>, call: &ast::ExprCall, line: usize) {
        let c = callee.unwrap_or("");
        let mut at = STATIC_ARGV_LIST_AT
            .iter()
            .find(|&&(k, _)| k == c)
            .map(|&(_, v)| v);
        if at.is_none() && self.shared.argv_wrappers.contains(c) {
            at = Some(0);
        }
        if let Some(idx) = at {
            if let Some(argv) = call.arguments.args.get(idx) {
                match argv {
                    ast::Expr::List(l) => self.interpreter_command(&l.elts, line, Some(true)),
                    ast::Expr::Tuple(t) => self.interpreter_command(&t.elts, line, Some(true)),
                    _ => {}
                }
            }
            return;
        }
        if let Some(&(_, start)) = ARGV_UNPACKED_FROM.iter().find(|&&(k, _)| k == c)
            && start <= call.arguments.args.len()
        {
            self.interpreter_command(&call.arguments.args[start..], line, None);
        }
    }

    fn interpreter_command(&mut self, elements: &[ast::Expr], line: usize, bare: Option<bool>) {
        let Some(first) = elements.first() else {
            return;
        };
        if !self.is_interpreter(first, 0) {
            return;
        }
        if let Some(want_bare) = bare {
            let is_bare = const_str(Some(first)).is_some_and(|t| !t.contains('/'));
            if is_bare != want_bare {
                return;
            }
        }
        let mut idx = 1;
        while idx < elements.len() {
            let el = &elements[idx];
            if matches!(el, ast::Expr::Starred(_)) {
                self.add_restricted(line, "python subprocess with arguments built with *", "");
                return;
            }
            let flag = const_str(Some(el));
            if flag == Some("-c") {
                self.add_restricted(line, "python -c", "");
                return;
            }
            if flag == Some("-") {
                self.add_restricted(line, "python source on standard input", "");
                return;
            }
            if flag == Some("-m") {
                self.module_target(elements.get(idx + 1), line);
                return;
            }
            if let Some(f) = flag
                && f.starts_with('-')
            {
                idx += if FLAGS_WITH_VALUE.contains(&f) { 2 } else { 1 };
                continue;
            }
            self.file_target(el, line);
            return;
        }
    }

    fn is_interpreter(&self, expr: &ast::Expr, depth: usize) -> bool {
        if depth > 4 {
            return false;
        }
        if self.dotted(expr).as_deref() == Some("sys.executable") {
            return true;
        }
        if let Some(text) = const_str(Some(expr)) {
            let tail = text.rsplit('/').next().unwrap_or(text);
            return self.shared.interpreter_re.is_match(tail);
        }
        if let ast::Expr::Name(n) = expr {
            if self.interpreter_parameter(n.id.as_str()) {
                return true;
            }
            if let Some(val) = self.arena.constant(self.scope, n.id.as_str()) {
                return self.is_interpreter(val, depth + 1);
            }
        }
        false
    }

    fn interpreter_parameter(&self, name: &str) -> bool {
        let (declared, ann) = self.arena.parameter(self.scope, name);
        if !declared {
            return false;
        }
        let Some(ann) = ann else {
            return false;
        };
        match ann {
            ast::Expr::Name(n) => {
                n.id.as_str() == "Interpreter" && self.arena.find(self.scope, "Interpreter").1
            }
            ast::Expr::Attribute(_) => self
                .dotted(ann)
                .is_some_and(|d| d.rsplit('.').next() == Some("Interpreter")),
            _ => false,
        }
    }

    fn module_target(&mut self, name: Option<&ast::Expr>, line: usize) {
        let text = name.and_then(|n| self.string_value(n, 0));
        let Some(text) = text.filter(|t| !t.contains('{')) else {
            self.add_restricted(line, "python -m of a module that is not a literal", "");
            return;
        };
        if !self.ctx.is_first_party_name(&text) {
            return;
        }
        let Some(file) = self.ctx.resolve_module(&text).and_then(|m| m.file) else {
            self.add_problem(
                line,
                format!("`python -m {text}` names no tracked module"),
                Code::UnresolvedImport,
            );
            return;
        };
        self.add_fact(
            file.clone(),
            line,
            FactKind::Import,
            Vec::new(),
            format!("python -m {text}"),
        );
        if let Some(prefix) = file.strip_suffix("__init__.py") {
            let entry = format!("{prefix}__main__.py");
            if self.ctx.modules.universe.files.contains(&entry) {
                self.add_fact(
                    entry,
                    line,
                    FactKind::Import,
                    Vec::new(),
                    format!("python -m {text}"),
                );
            }
        }
    }

    fn file_target(&mut self, expr: &ast::Expr, line: usize) {
        let Some(path) = self.literal_path(expr, 0) else {
            self.add_restricted(
                line,
                "python subprocess that runs something other than a literal repository file",
                "",
            );
            return;
        };
        if !self.ctx.modules.universe.files.contains(&path) {
            self.add_problem(
                line,
                format!("`python {path}` names no tracked file"),
                Code::UnresolvedImport,
            );
            return;
        }
        if path != self.path {
            self.add_fact(
                path.clone(),
                line,
                FactKind::Import,
                Vec::new(),
                format!("python {path}"),
            );
        }
    }

    fn literal_path(&self, expr: &ast::Expr, depth: usize) -> Option<String> {
        if depth > 40 {
            return None;
        }
        if let Some(text) = const_str(Some(expr)) {
            if text.is_empty() || text.starts_with('/') || text.starts_with('~') {
                return None;
            }
            let parts: Vec<&str> = text.split('/').collect();
            return Some(normalize_posix(&parts));
        }
        match expr {
            ast::Expr::Name(n) => {
                if n.id.as_str() == "__file__" {
                    let (o, b) = self.arena.find(self.scope, "__file__");
                    if o.is_none() && !b {
                        return Some(self.path.to_string());
                    }
                }
                let val = self.arena.constant(self.scope, n.id.as_str())?;
                self.literal_path(val, depth + 1)
            }
            ast::Expr::Call(c) => {
                if matches!(&*c.func, ast::Expr::Name(n) if n.id.as_str() == "str")
                    && c.arguments.args.len() == 1
                {
                    return self.literal_path(&c.arguments.args[0], depth + 1);
                }
                if matches!(
                    self.dotted(&c.func).as_deref(),
                    Some("pathlib.Path" | "pathlib.PurePath")
                ) {
                    return if c.arguments.args.len() == 1 {
                        self.literal_path(&c.arguments.args[0], depth + 1)
                    } else {
                        None
                    };
                }
                let ast::Expr::Attribute(a) = &*c.func else {
                    return None;
                };
                let owner = self.literal_path(&a.value, depth + 1)?;
                if matches!(a.attr.as_str(), "resolve" | "absolute") && c.arguments.args.is_empty()
                {
                    return Some(owner);
                }
                if a.attr.as_str() == "with_name"
                    && c.arguments.args.len() == 1
                    && let Some(name) = const_str(Some(&c.arguments.args[0]))
                {
                    return posix_with_name(&owner, name);
                }
                None
            }
            ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Div) => {
                let left = self.literal_path(&b.left, depth + 1)?;
                let right = const_str(Some(&b.right))?;
                Some(join_posix(&left, right))
            }
            ast::Expr::Attribute(a) => {
                if a.attr.as_str() == "__file__" {
                    return self.module_file(&a.value);
                }
                if a.attr.as_str() == "parent" {
                    return Some(posix_parent(&self.literal_path(&a.value, depth + 1)?));
                }
                None
            }
            ast::Expr::Subscript(s) => {
                let ast::Expr::Attribute(a) = &*s.value else {
                    return None;
                };
                if a.attr.as_str() != "parents" {
                    return None;
                }
                let ast::Expr::NumberLiteral(nl) = &*s.slice else {
                    return None;
                };
                let ast::Number::Int(int) = &nl.value else {
                    return None;
                };
                let idx = int.as_usize()?;
                let base = self.literal_path(&a.value, depth + 1)?;
                let parents = posix_parents(&base);
                parents.get(idx).cloned()
            }
            _ => None,
        }
    }

    // --- Fixture scan ---

    fn fixture_name(&self, f: &ast::StmtFunctionDef) -> Option<String> {
        for deco in &f.decorator_list {
            let target = match &deco.expression {
                ast::Expr::Call(c) => &*c.func,
                other => other,
            };
            if !self
                .dotted(target)
                .is_some_and(|d| FIXTURE_DECORATORS.contains(&d.as_str()))
            {
                continue;
            }
            if let ast::Expr::Call(c) = &deco.expression {
                for kw in &c.arguments.keywords {
                    if kw.arg.as_deref() == Some("name") {
                        let val = match &kw.value {
                            ast::Expr::StringLiteral(sl) => Some(sl.value.to_str().to_string()),
                            ast::Expr::BooleanLiteral(b) => {
                                Some(if b.value { "True" } else { "False" }.to_string())
                            }
                            ast::Expr::NoneLiteral(_) => Some("None".to_string()),
                            ast::Expr::NumberLiteral(n) => Some(match &n.value {
                                ast::Number::Int(i) => i.to_string(),
                                ast::Number::Float(fl) => fl.to_string(),
                                ast::Number::Complex { real, imag } => format!("({real}+{imag}j)"),
                            }),
                            _ => None,
                        };
                        if let Some(v) = val {
                            return Some(v);
                        }
                    }
                }
            }
            return Some(f.name.to_string());
        }
        None
    }

    fn record_fixture_function(&mut self, f: &ast::StmtFunctionDef, line: usize, top_level: bool) {
        let registered = self.fixture_name(f);
        if let Some(ref reg) = registered {
            self.fixtures.defs.insert(reg.clone());
        }
        let is_test = self.test_file && top_level && f.name.starts_with("test");
        if registered.is_none() && !is_test && !(self.test_file && top_level) {
            return;
        }
        // requested names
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
            match self.dotted(&c.func).as_deref() {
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
                                    let t = part.trim();
                                    if !t.is_empty() {
                                        excluded.insert(t.to_string());
                                    }
                                }
                            }
                            ast::Expr::List(l) => {
                                for e in &l.elts {
                                    if let Some(s) = const_str(Some(e)) {
                                        excluded.insert(s.to_string());
                                    }
                                }
                            }
                            ast::Expr::Tuple(t) => {
                                for e in &t.elts {
                                    if let Some(s) = const_str(Some(e)) {
                                        excluded.insert(s.to_string());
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

        // Walk function body for imports, callees, local_calls, names_loaded, getfixturevalue
        let mut imported_modules = Vec::new();
        let mut callees = Vec::new();
        let mut local_calls = Vec::new();
        let mut names_loaded = Vec::new();

        struct FuncWalk<'a, 'b, 'u> {
            scanner: &'a PyScanner<'b, 'u>,
            reqs: &'a mut Vec<String>,
            imported: &'a mut Vec<String>,
            callees: &'a mut Vec<String>,
            local_calls: &'a mut Vec<String>,
            names_loaded: &'a mut Vec<String>,
        }
        impl<'s, 'a, 'b, 'u> Visitor<'s> for FuncWalk<'a, 'b, 'u> {
            fn visit_stmt(&mut self, s: &'s ast::Stmt) {
                match s {
                    ast::Stmt::Import(imp) => {
                        for a in &imp.names {
                            self.imported.push(a.name.to_string());
                        }
                    }
                    ast::Stmt::ImportFrom(imp) => {
                        if let Some(ref m) = imp.module {
                            self.imported.push(m.to_string());
                            for a in &imp.names {
                                self.imported.push(format!("{m}.{}", a.name));
                            }
                        }
                    }
                    _ => {}
                }
                walk_stmt(self, s);
            }
            fn visit_expr(&mut self, e: &'s ast::Expr) {
                match e {
                    ast::Expr::Call(c) => {
                        if let Some(d) = self.scanner.dotted(&c.func) {
                            self.callees.push(d);
                        }
                        if let ast::Expr::Name(n) = &*c.func {
                            self.local_calls.push(n.id.to_string());
                        }
                        if let ast::Expr::Attribute(a) = &*c.func
                            && a.attr.as_str() == "getfixturevalue"
                            && let Some(arg) = const_str(c.arguments.args.first())
                        {
                            self.reqs.push(arg.to_string());
                        }
                    }
                    ast::Expr::Name(n) if matches!(n.ctx, ast::ExprContext::Load) => {
                        self.names_loaded.push(n.id.to_string());
                    }
                    _ => {}
                }
                walk_expr(self, e);
            }
        }
        let mut fw = FuncWalk {
            scanner: self,
            reqs: &mut reqs,
            imported: &mut imported_modules,
            callees: &mut callees,
            local_calls: &mut local_calls,
            names_loaded: &mut names_loaded,
        };
        fw.visit_body(&f.body);
        for d in &f.decorator_list {
            fw.visit_expr(&d.expression);
        }

        let end_line = self.line_of(f.range.end());
        let fi = FixtureFunction {
            name: f.name.to_string(),
            line,
            registered: registered.clone(),
            end_line,
            is_async: f.is_async,
            requests: reqs.clone(),
            imported_modules,
            callees,
            local_calls,
            names_loaded,
        };
        if registered.is_some() || is_test {
            for r in reqs {
                self.fixtures.requests.push(FixtureRequest {
                    skip_self: registered.as_deref() == Some(r.as_str()),
                    name: r,
                    line,
                });
            }
            self.fixtures.functions.push(fi);
        } else if self.test_file && top_level {
            self.fixtures.helpers.push(fi);
        }
    }

    fn record_fixture_call(&mut self, call: &ast::ExprCall, callee: Option<&str>, line: usize) {
        if callee == Some("pytest.mark.usefixtures") {
            for a in &call.arguments.args {
                if let Some(name) = const_str(Some(a)) {
                    self.fixtures.requests.push(FixtureRequest {
                        name: name.to_string(),
                        line,
                        skip_self: false,
                    });
                }
            }
        } else if let ast::Expr::Attribute(a) = &*call.func
            && a.attr.as_str() == "getfixturevalue"
            && let Some(name) = const_str(call.arguments.args.first())
        {
            self.fixtures.requests.push(FixtureRequest {
                name: name.to_string(),
                line,
                skip_self: false,
            });
        }
    }

    // --- Entropy finish ---

    fn entropy_finish(&mut self) -> Vec<crate::model::EntropySite> {
        if !self.records_ambient {
            return Vec::new();
        }
        let mut scopes = std::mem::take(&mut self.entropy_scopes);
        if self.entropy_marked.first().copied().unwrap_or(false) {
            scopes.push((self.suite.to_vec(), self.scope));
        }
        let counters = if scopes.is_empty() {
            FxHashSet::default()
        } else {
            self.counter_names()
        };
        let mut found = Vec::new();
        let outer = self.scope;
        for (body, sc) in scopes {
            self.scope = sc;
            let sites = entropy_function_sites(
                &body,
                self.line_index,
                &|e| self.dotted(e),
                &|name| {
                    let (o, b) = self.arena.find(self.scope, name);
                    o.is_none() && !b
                },
                &counters,
            );
            found.extend(sites);
        }
        self.scope = outer;
        // clock_values at module level
        let mut wrappers = std::mem::take(&mut self.entropy_wrappers);
        for stmt in self.suite {
            let (name, value, line) = match stmt {
                ast::Stmt::Assign(a) if a.targets.len() == 1 => match &a.targets[0] {
                    ast::Expr::Name(n) => (
                        n.id.as_str(),
                        Some(&*a.value),
                        self.line_of(a.range.start()),
                    ),
                    _ => continue,
                },
                ast::Stmt::AnnAssign(a) => match &*a.target {
                    ast::Expr::Name(n) => (
                        n.id.as_str(),
                        a.value.as_deref(),
                        self.line_of(a.range.start()),
                    ),
                    _ => continue,
                },
                _ => continue,
            };
            if name.starts_with('_')
                && let Some(val) = value
                && value_wrapper(val, &|e| self.dotted(e)).is_some()
            {
                wrappers.push((name.to_string(), line));
            }
        }
        if !wrappers.is_empty() {
            let used = self.used_as_value();
            for (name, line) in wrappers {
                if !used.contains(&name) {
                    found.push(crate::model::EntropySite {
                        line,
                        what: format!("interval-wrapper {name}"),
                    });
                }
            }
        }
        found
    }

    fn counter_names(&self) -> FxHashSet<String> {
        struct CounterWalk<'a, 'b, 'u> {
            scanner: &'a PyScanner<'b, 'u>,
            names: FxHashSet<String>,
        }
        impl<'s, 'a, 'b, 'u> Visitor<'s> for CounterWalk<'a, 'b, 'u> {
            fn visit_stmt(&mut self, s: &'s ast::Stmt) {
                match s {
                    ast::Stmt::Assign(a) => {
                        if let ast::Expr::Call(c) = &*a.value
                            && is_counter_factory(self.scanner.dotted(&c.func).as_deref())
                        {
                            for t in &a.targets {
                                self.names.insert(target_tail_name(t));
                            }
                        }
                    }
                    ast::Stmt::AnnAssign(a) => {
                        if let Some(ast::Expr::Call(c)) = a.value.as_deref()
                            && is_counter_factory(self.scanner.dotted(&c.func).as_deref())
                        {
                            self.names.insert(target_tail_name(&a.target));
                        }
                    }
                    _ => {}
                }
                walk_stmt(self, s);
            }
        }
        let mut cw = CounterWalk {
            scanner: self,
            names: FxHashSet::default(),
        };
        cw.visit_body(self.suite);
        cw.names
    }

    fn used_as_value(&self) -> FxHashSet<String> {
        struct ValueWalk {
            called: FxHashSet<TextRange>,
        }
        impl<'s> Visitor<'s> for ValueWalk {
            fn visit_expr(&mut self, e: &'s ast::Expr) {
                if let ast::Expr::Call(c) = e {
                    self.called.insert(c.func.range());
                }
                walk_expr(self, e);
            }
        }
        struct CollectNames<'a> {
            called: &'a FxHashSet<TextRange>,
            names: FxHashSet<String>,
        }
        impl<'s, 'a> Visitor<'s> for CollectNames<'a> {
            fn visit_expr(&mut self, e: &'s ast::Expr) {
                if !self.called.contains(&e.range()) {
                    match e {
                        ast::Expr::Name(n) if matches!(n.ctx, ast::ExprContext::Load) => {
                            self.names.insert(n.id.to_string());
                        }
                        ast::Expr::Attribute(a) if matches!(a.ctx, ast::ExprContext::Load) => {
                            self.names.insert(a.attr.to_string());
                        }
                        _ => {}
                    }
                }
                walk_expr(self, e);
            }
        }
        let mut vw = ValueWalk {
            called: FxHashSet::default(),
        };
        vw.visit_body(self.suite);
        let mut cn = CollectNames {
            called: &vw.called,
            names: FxHashSet::default(),
        };
        cn.visit_body(self.suite);
        cn.names
    }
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

fn target_tail_name(expr: &ast::Expr) -> String {
    match expr {
        ast::Expr::Attribute(a) => a.attr.to_string(),
        ast::Expr::Name(n) => n.id.to_string(),
        _ => String::new(),
    }
}

fn is_monkeypatch(func: &ast::Expr) -> bool {
    let ast::Expr::Attribute(a) = func else {
        return false;
    };
    if !MONKEYPATCH_METHODS.contains(&a.attr.as_str()) {
        return false;
    }
    let name = match &*a.value {
        ast::Expr::Name(n) => n.id.as_str(),
        ast::Expr::Attribute(inner) => inner.attr.as_str(),
        _ => "",
    };
    name.to_lowercase().contains("monkeypatch")
}

fn patched_names(call: &ast::ExprCall, kind: &str) -> Vec<String> {
    if kind == "object" {
        return const_str(call.arguments.args.get(1))
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
    }
    if kind == "multiple" {
        return call
            .arguments
            .keywords
            .iter()
            .filter_map(|k| {
                let a = k.arg.as_deref()?;
                (!PATCH_OPTIONS.contains(&a)).then(|| a.to_string())
            })
            .collect();
    }
    Vec::new()
}

fn plugin_names(value: &ast::Expr) -> Option<Vec<String>> {
    match value {
        ast::Expr::StringLiteral(sl) => Some(vec![sl.value.to_str().to_string()]),
        ast::Expr::List(l) => {
            let mut out = Vec::new();
            for e in &l.elts {
                out.push(const_str(Some(e))?.to_string());
            }
            Some(out)
        }
        ast::Expr::Tuple(t) => {
            let mut out = Vec::new();
            for e in &t.elts {
                out.push(const_str(Some(e))?.to_string());
            }
            Some(out)
        }
        _ => None,
    }
}
