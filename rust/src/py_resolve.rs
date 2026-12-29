use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::parse_module;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{py_repr, within};
use crate::tables::tables;
use crate::universe::{MANIFEST, Universe};

const REEXPORT_HOPS: usize = 6;

#[derive(Debug, Clone)]
pub struct StandaloneProject {
    pub directory: String,
    pub packages: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct ModuleInfo {
    pub file: Option<String>,
    #[allow(dead_code)]
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct ClassFacts {
    pub module: String,
    pub name: String,
    pub methods: FxHashSet<String>,
    pub abstract_: bool,
    pub bases: Vec<String>,
    pub file: String,
}

#[derive(Debug, Clone)]
pub struct Bindings {
    pub names: FxHashSet<String>,
    pub dynamic: bool,
    pub defined: FxHashSet<String>,
    pub imported: FxHashSet<String>,
    pub all_names: FxHashSet<String>,
    pub classes: Vec<ClassFacts>,
    pub reexports: Vec<(String, String)>,
    pub strings: Vec<(String, String)>,
}

impl Bindings {
    pub fn dynamic_empty() -> Self {
        Self {
            names: FxHashSet::default(),
            dynamic: true,
            defined: FxHashSet::default(),
            imported: FxHashSet::default(),
            all_names: FxHashSet::default(),
            classes: Vec::new(),
            reexports: Vec::new(),
            strings: Vec::new(),
        }
    }

    pub fn provides(&self, name: &str) -> bool {
        self.dynamic || self.names.contains(name) || tables().always_module_names.contains(name)
    }

    pub fn is_imported_binding(&self, name: &str) -> bool {
        !self.dynamic
            && self.imported.contains(name)
            && !self.defined.contains(name)
            && !self.all_names.contains(name)
    }
}

pub struct PythonModules<'u> {
    pub universe: &'u Universe,
    pub python_files: Vec<String>,
    pub standalone_projects: Vec<StandaloneProject>,
    bindings_cache: Mutex<FxHashMap<String, Arc<Bindings>>>,
    module_cache: Mutex<FxHashMap<String, Option<ModuleInfo>>>,
}

impl<'u> PythonModules<'u> {
    pub fn build(universe: &'u Universe) -> Result<Self, String> {
        let python_files = universe.files_ending(&[".py"]);
        let root_manifest = if universe.files.contains(MANIFEST) {
            universe.load_text(MANIFEST).unwrap_or_default()
        } else {
            String::new()
        };
        let projects = load_standalone_projects(&universe.files_sorted, &root_manifest, universe)?;
        Ok(Self {
            universe,
            python_files,
            standalone_projects: projects,
            bindings_cache: Mutex::new(FxHashMap::default()),
            module_cache: Mutex::new(FxHashMap::default()),
        })
    }

    pub fn context<'a>(&'a self, origin: &str) -> ModuleContext<'a, 'u> {
        let project = self.standalone_projects.iter().find(|p| {
            origin == p.directory
                || (origin.len() > p.directory.len()
                    && origin.starts_with(&p.directory)
                    && origin.as_bytes()[p.directory.len()] == b'/')
        });
        self.make_context(project)
    }

    pub fn context_for_module<'a>(&'a self, dotted: &str) -> ModuleContext<'a, 'u> {
        let head = dotted.split('.').next().unwrap_or(dotted);
        let project = self
            .standalone_projects
            .iter()
            .find(|p| p.packages.iter().any(|(name, _)| name == head));
        self.make_context(project)
    }

    fn make_context<'a>(&'a self, project: Option<&'a StandaloneProject>) -> ModuleContext<'a, 'u> {
        let mut aliases = FxHashMap::default();
        if let Some(p) = project {
            for (k, v) in &p.packages {
                aliases.insert(k.as_str(), v.as_str());
            }
        }
        let mut roots: FxHashSet<String> = self
            .universe
            .children
            .get("")
            .map(|v| {
                v.iter()
                    .map(|n| n.strip_suffix(".py").unwrap_or(n).to_string())
                    .collect()
            })
            .unwrap_or_default();
        for &k in aliases.keys() {
            roots.insert(k.to_string());
        }
        ModuleContext {
            modules: self,
            aliases,
            roots,
            bindings_deps: None,
        }
    }

    pub fn resolve_module_root(&self, dotted: &str) -> Option<ModuleInfo> {
        self.context("").resolve_module(dotted)
    }

    pub fn is_first_party_root(&self, dotted: &str) -> bool {
        let head = dotted.split('.').next().unwrap_or(dotted);
        self.universe
            .children
            .get("")
            .is_some_and(|v| v.iter().any(|n| n.strip_suffix(".py").unwrap_or(n) == head))
    }

    pub fn module_bindings(&self, file: &str) -> Arc<Bindings> {
        if let Some(hit) = self.bindings_cache.lock().unwrap().get(file) {
            return Arc::clone(hit);
        }
        let raw = if !self.universe.files.contains(file) {
            Arc::new(Bindings::dynamic_empty())
        } else {
            match self.universe.load_text(file) {
                Ok(src) => Arc::new(parse_module_bindings(&src, file)),
                Err(_) => Arc::new(Bindings::dynamic_empty()),
            }
        };
        let ctx = self.context(file);
        let canonicalized = Arc::new(Bindings {
            names: raw.names.clone(),
            dynamic: raw.dynamic,
            defined: raw.defined.clone(),
            imported: raw.imported.clone(),
            all_names: raw.all_names.clone(),
            classes: raw
                .classes
                .iter()
                .map(|c| ClassFacts {
                    module: c.module.clone(),
                    name: c.name.clone(),
                    methods: c.methods.clone(),
                    abstract_: c.abstract_,
                    bases: c.bases.iter().map(|b| ctx.canonical_name(b)).collect(),
                    file: c.file.clone(),
                })
                .collect(),
            reexports: raw
                .reexports
                .iter()
                .map(|(n, o)| (n.clone(), ctx.canonical_name(o)))
                .collect(),
            strings: raw.strings.clone(),
        });
        self.bindings_cache
            .lock()
            .unwrap()
            .insert(file.to_string(), Arc::clone(&canonicalized));
        canonicalized
    }

    pub fn find_class(
        &self,
        dotted: &str,
        hops: usize,
        ctx: &ModuleContext<'_, 'u>,
    ) -> Option<ClassFacts> {
        if hops == 0 || !ctx.is_first_party_name(dotted) {
            return None;
        }
        let (owner, name) = dotted.rsplit_once('.')?;
        let module = ctx.resolve_module(owner)?;
        let file = module.file.as_deref()?;
        let read = ctx.module_bindings(file);
        if let Some(c) = read.classes.iter().find(|c| c.name == name) {
            return Some(c.clone());
        }
        let origin = read
            .reexports
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, o)| o.as_str())?;
        if origin == dotted {
            return None;
        }
        self.find_class(origin, hops - 1, ctx)
    }

    pub fn overridable_methods(
        &self,
        facts: &ClassFacts,
        ctx: &ModuleContext<'_, 'u>,
    ) -> FxHashSet<String> {
        let mut found = facts.methods.clone();
        let mut pending: Vec<(String, usize)> = facts
            .bases
            .iter()
            .map(|b| (b.clone(), REEXPORT_HOPS))
            .collect();
        while let Some((base, hops)) = pending.pop() {
            if let Some(parent) = self.find_class(&base, REEXPORT_HOPS, ctx)
                && hops > 0
            {
                found.extend(parent.methods.iter().cloned());
                for b in parent.bases {
                    pending.push((b, hops - 1));
                }
            }
        }
        found
    }
}

pub struct ModuleContext<'a, 'u> {
    pub modules: &'a PythonModules<'u>,
    pub aliases: FxHashMap<&'a str, &'a str>,
    pub roots: FxHashSet<String>,
    bindings_deps: Option<RefCell<BTreeSet<String>>>,
}

impl<'a, 'u> ModuleContext<'a, 'u> {
    pub fn with_dep_tracking(mut self) -> Self {
        self.bindings_deps = Some(RefCell::new(BTreeSet::new()));
        self
    }

    pub fn module_bindings(&self, file: &str) -> Arc<Bindings> {
        if let Some(ref deps) = self.bindings_deps {
            deps.borrow_mut().insert(file.to_string());
        }
        self.modules.module_bindings(file)
    }

    pub fn take_bindings_deps(&self) -> Vec<String> {
        match self.bindings_deps {
            Some(ref deps) => deps.borrow_mut().split_off("").into_iter().collect(),
            None => Vec::new(),
        }
    }
    pub fn canonical_name(&self, dotted: &str) -> String {
        let (head, tail) = match dotted.split_once('.') {
            Some((h, t)) => (h, Some(t)),
            None => (dotted, None),
        };
        if let Some(phys) = self.aliases.get(head) {
            let p = phys.replace('/', ".");
            match tail {
                Some(t) => format!("{p}.{t}"),
                None => p,
            }
        } else {
            dotted.to_string()
        }
    }

    pub fn is_first_party_name(&self, dotted: &str) -> bool {
        let head = dotted.split('.').next().unwrap_or(dotted);
        self.roots.contains(head)
    }

    pub fn resolve_module(&self, dotted: &str) -> Option<ModuleInfo> {
        let canon = self.canonical_name(dotted);
        if let Some(hit) = self.modules.module_cache.lock().unwrap().get(&canon) {
            return hit.clone();
        }
        let path = canon.replace('.', "/");
        let py = format!("{path}.py");
        let init = format!("{path}/__init__.py");
        let found = if self.modules.universe.files.contains(&py) {
            Some(ModuleInfo {
                file: Some(py.clone()),
                path: py,
            })
        } else if self.modules.universe.files.contains(&init) {
            Some(ModuleInfo {
                file: Some(init),
                path,
            })
        } else if !path.is_empty() && self.modules.universe.dirs.contains(&path) {
            Some(ModuleInfo { file: None, path })
        } else {
            None
        };
        self.modules
            .module_cache
            .lock()
            .unwrap()
            .insert(canon, found.clone());
        found
    }
}

const PY_KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class", "continue",
    "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import",
    "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while",
    "with", "yield",
];

fn is_str_list(val: Option<&toml::Value>) -> Option<Vec<&str>> {
    let arr = val?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?);
    }
    Some(out)
}

fn is_valid_relative_posix(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains('\\')
        && value
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn is_valid_py_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !PY_KEYWORDS.contains(&name)
}

fn project_markers<'a>(files: &'a [String], roots: &[&str]) -> BTreeMap<&'a str, &'a str> {
    let mut markers = BTreeMap::new();
    for path in files {
        let Some((dir, name)) = path.rsplit_once('/') else {
            continue;
        };
        if !roots.iter().any(|root| within(dir, root)) {
            continue;
        }
        if name == "pyproject.toml" {
            markers.insert(dir, path.as_str());
        } else if name.starts_with("requirements") && name.ends_with(".txt") {
            markers.entry(dir).or_insert(path.as_str());
        }
    }
    markers
        .iter()
        .filter(|(project, marker)| {
            marker.ends_with("/pyproject.toml")
                || !markers
                    .keys()
                    .any(|other| other != *project && within(project, other))
        })
        .map(|(&project, &marker)| (project, marker))
        .collect()
}

fn wheel_packages(path: &str, text: &str) -> Result<Option<Vec<String>>, String> {
    let doc: toml::Value = toml::from_str(text)
        .map_err(|e| format!("{path}: invalid standalone project metadata: {e}"))?;
    let backend = doc.get("build-system").and_then(|v| v.get("build-backend"));
    let build = doc
        .get("tool")
        .and_then(|v| v.get("hatch"))
        .and_then(|v| v.get("build"));
    let wheel = build
        .and_then(|v| v.get("targets"))
        .and_then(|v| v.get("wheel"));
    if backend.and_then(toml::Value::as_str) != Some("hatchling.build")
        && (backend.is_some() || wheel.is_none())
    {
        return Ok(None);
    }
    if [build, wheel]
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .any(|opts| {
            ["sources", "force-include", "only-include"]
                .iter()
                .any(|key| opts.contains_key(*key))
        })
    {
        return Err(format!(
            "{path}: standalone wheel source rewrites are unsupported"
        ));
    }
    let packages = is_str_list(wheel.and_then(|v| v.get("packages")))
        .filter(|paths| !paths.is_empty())
        .ok_or_else(|| {
            format!("{path}: standalone source requires nonempty Hatch wheel.packages")
        })?;
    Ok(Some(packages.into_iter().map(str::to_string).collect()))
}

fn source_packages(project: &str, files: &[String]) -> Vec<String> {
    let prefix = format!("{project}/");
    let packages: Vec<&str> = files
        .iter()
        .filter_map(|path| path.strip_prefix(&prefix)?.strip_suffix("/__init__.py"))
        .collect();
    let src: Vec<String> = packages
        .iter()
        .filter(|path| {
            path.strip_prefix("src/")
                .is_some_and(|name| !name.contains('/'))
        })
        .map(|path| (*path).to_string())
        .collect();
    if !src.is_empty() {
        return src;
    }
    packages
        .into_iter()
        .filter(|path| !path.contains('/') && !matches!(*path, "src" | "tests" | "test"))
        .map(str::to_string)
        .collect()
}

fn load_standalone_projects(
    files: &[String],
    root_manifest: &str,
    universe: &Universe,
) -> Result<Vec<StandaloneProject>, String> {
    let Ok(doc) = toml::from_str::<toml::Value>(root_manifest) else {
        return Ok(Vec::new());
    };
    let roots = is_str_list(doc.get("roles").and_then(|v| v.get("standalone"))).unwrap_or_default();
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let projects = project_markers(files, &roots);
    for root in &roots {
        if !projects.keys().any(|project| within(project, root)) {
            return Err(format!(
                "{root}: standalone source has no explicit project metadata"
            ));
        }
    }
    for project in projects.keys() {
        if projects
            .keys()
            .any(|other| other != project && within(project, other))
        {
            return Err(format!(
                "{project}: nested standalone project ownership is ambiguous"
            ));
        }
    }
    for path in files {
        if path.ends_with(".py")
            && roots.iter().any(|root| within(path, root))
            && !projects.keys().any(|project| within(path, project))
        {
            return Err(format!("{path}: standalone source has no owning project"));
        }
    }

    let top_names: FxHashSet<&str> = files
        .iter()
        .map(|p| {
            let head = p.split('/').next().unwrap_or(p);
            head.strip_suffix(".py").unwrap_or(head)
        })
        .collect();
    let mut found = Vec::new();
    let mut aliases = FxHashSet::default();
    for (project, marker) in projects {
        let wheel = if marker.ends_with("/pyproject.toml") {
            let text = universe
                .load_text(marker)
                .map_err(|e| format!("{marker}: {e}"))?;
            wheel_packages(marker, &text)?
        } else {
            None
        };
        let mut owned = Vec::new();
        for pkg in wheel.unwrap_or_else(|| source_packages(project, files)) {
            let name = pkg.rsplit('/').next().unwrap_or(&pkg);
            if !is_valid_relative_posix(&pkg) || !is_valid_py_ident(name) {
                return Err(format!(
                    "{marker}: invalid wheel package path {}",
                    py_repr(&pkg)
                ));
            }
            if tables().stdlib_modules.contains(name) {
                return Err(format!(
                    "{project}: native package alias {} collides with the standard library",
                    py_repr(name)
                ));
            }
            if top_names.contains(name) || !aliases.insert(name.to_string()) {
                return Err(format!(
                    "{project}: native package alias {} collides with another owner",
                    py_repr(name)
                ));
            }
            let physical = format!("{project}/{pkg}");
            let prefix = format!("{physical}/");
            if !files
                .iter()
                .any(|file| file.starts_with(&prefix) && file.ends_with(".py"))
            {
                return Err(format!(
                    "{marker}: wheel package {} has no Python source",
                    py_repr(&pkg)
                ));
            }
            owned.push((name.to_string(), physical));
        }
        found.push(StandaloneProject {
            directory: project.to_string(),
            packages: owned,
        });
    }
    Ok(found)
}

// --- Lexical Scope ---

#[derive(Debug, Clone)]
pub struct Scope {
    pub imports: FxHashMap<String, String>,
    pub parameters: FxHashMap<String, Option<ast::Expr>>,
    pub shadowed: FxHashSet<String>,
    pub stores: FxHashMap<String, usize>,
    pub values: FxHashMap<String, ast::Expr>,
    pub is_class: bool,
    pub closure_override: Option<usize>,
    pub parent: Option<usize>,
}

#[derive(Debug, Default)]
pub struct ScopeArena {
    pub scopes: Vec<Scope>,
    canonical_aliases: FxHashMap<String, String>,
}

impl ScopeArena {
    pub fn new(aliases: &FxHashMap<&str, &str>) -> Self {
        let mut canonical_aliases = FxHashMap::default();
        for (&k, &v) in aliases {
            canonical_aliases.insert(k.to_string(), v.to_string());
        }
        Self {
            scopes: Vec::new(),
            canonical_aliases,
        }
    }

    pub fn canonicalize(&self, origin: &str) -> String {
        if self.canonical_aliases.is_empty() {
            return origin.to_string();
        }
        let (head, tail) = match origin.split_once('.') {
            Some((h, t)) => (h, Some(t)),
            None => (origin, None),
        };
        if let Some(phys) = self.canonical_aliases.get(head) {
            let p = phys.replace('/', ".");
            match tail {
                Some(t) => format!("{p}.{t}"),
                None => p,
            }
        } else {
            origin.to_string()
        }
    }

    pub fn push(&mut self, parent: Option<usize>, is_class: bool) -> usize {
        let id = self.scopes.len();
        self.scopes.push(Scope {
            imports: FxHashMap::default(),
            parameters: FxHashMap::default(),
            shadowed: FxHashSet::default(),
            stores: FxHashMap::default(),
            values: FxHashMap::default(),
            is_class,
            closure_override: None,
            parent,
        });
        id
    }

    pub fn bind_import(&mut self, scope_id: usize, name: &str, origin: &str) {
        let canon = self.canonicalize(origin);
        let sc = &mut self.scopes[scope_id];
        if let Some(known) = sc.imports.get(name)
            && known != &canon
        {
            sc.shadowed.insert(name.to_string());
        }
        sc.imports.insert(name.to_string(), canon);
    }

    pub fn bind_target(&mut self, scope_id: usize, target: &ast::Expr) {
        match target {
            ast::Expr::Name(n) => {
                let sc = &mut self.scopes[scope_id];
                sc.shadowed.insert(n.id.to_string());
                *sc.stores.entry(n.id.to_string()).or_insert(0) += 1;
            }
            ast::Expr::Tuple(t) => {
                for e in &t.elts {
                    self.bind_target(scope_id, e);
                }
            }
            ast::Expr::List(l) => {
                for e in &l.elts {
                    self.bind_target(scope_id, e);
                }
            }
            ast::Expr::Starred(s) => self.bind_target(scope_id, &s.value),
            _ => {}
        }
    }

    pub fn find(&self, mut scope_id: usize, name: &str) -> (Option<String>, bool) {
        loop {
            let sc = &self.scopes[scope_id];
            if sc.shadowed.contains(name) {
                return (None, true);
            }
            if let Some(origin) = sc.imports.get(name) {
                return (Some(origin.clone()), true);
            }
            match sc.parent {
                Some(p) => scope_id = p,
                None => return (None, false),
            }
        }
    }

    pub fn constant(&self, mut scope_id: usize, name: &str) -> Option<&ast::Expr> {
        loop {
            let sc = &self.scopes[scope_id];
            if sc.shadowed.contains(name) {
                return if sc.stores.get(name).copied() == Some(1) {
                    sc.values.get(name)
                } else {
                    None
                };
            }
            scope_id = sc.parent?;
        }
    }

    pub fn parameter(&self, mut scope_id: usize, name: &str) -> (bool, Option<&ast::Expr>) {
        loop {
            let sc = &self.scopes[scope_id];
            if let Some(ann) = sc.parameters.get(name) {
                return (true, ann.as_ref());
            }
            if sc.shadowed.contains(name) {
                return (false, None);
            }
            match sc.parent {
                Some(p) => scope_id = p,
                None => return (false, None),
            }
        }
    }

    pub fn closure_parent(&self, mut scope_id: usize) -> Option<usize> {
        if let Some(ov) = self.scopes[scope_id].closure_override {
            return Some(ov);
        }
        while self.scopes[scope_id].is_class {
            scope_id = self.scopes[scope_id].parent?;
        }
        Some(scope_id)
    }

    pub fn annotation_scope(&mut self, parent: usize, type_params: &[ast::TypeParam]) -> usize {
        let ann = self.push(Some(parent), false);
        let cp = self.closure_parent(parent);
        let closure = self.push(cp, false);
        for tp in type_params {
            let name = match tp {
                ast::TypeParam::TypeVar(v) => v.name.as_str(),
                ast::TypeParam::ParamSpec(v) => v.name.as_str(),
                ast::TypeParam::TypeVarTuple(v) => v.name.as_str(),
            };
            self.scopes[ann].shadowed.insert(name.to_string());
            self.scopes[closure].shadowed.insert(name.to_string());
        }
        self.scopes[ann].closure_override = Some(closure);
        ann
    }

    pub fn collect_scope(
        &mut self,
        scope_id: usize,
        body: &[ast::Stmt],
        package: &[&str],
        walrus: bool,
    ) {
        if walrus {
            self.collect_everything(scope_id, body, package);
            return;
        }
        let mut stack: Vec<&ast::Stmt> = body.iter().collect();
        while let Some(stmt) = stack.pop() {
            match stmt {
                ast::Stmt::Import(imp) => {
                    for alias in &imp.names {
                        if let Some(ref asname) = alias.asname {
                            self.bind_import(scope_id, asname.as_str(), alias.name.as_str());
                        } else {
                            let head = alias.name.split('.').next().unwrap_or(alias.name.as_str());
                            self.bind_import(scope_id, head, head);
                        }
                    }
                }
                ast::Stmt::ImportFrom(imp) => {
                    if let Some(base) = absolute_base(imp, package) {
                        for alias in &imp.names {
                            if alias.name.as_str() != "*" {
                                let origin = if base.is_empty() {
                                    alias.name.to_string()
                                } else {
                                    format!("{base}.{}", alias.name)
                                };
                                let local = alias.asname.as_deref().unwrap_or(alias.name.as_str());
                                self.bind_import(scope_id, local, &origin);
                            }
                        }
                    }
                }
                ast::Stmt::FunctionDef(f) => {
                    self.scopes[scope_id].shadowed.insert(f.name.to_string());
                }
                ast::Stmt::ClassDef(c) => {
                    self.scopes[scope_id].shadowed.insert(c.name.to_string());
                }
                ast::Stmt::TypeAlias(ta) => {
                    self.bind_target(scope_id, &ta.name);
                }
                ast::Stmt::Assign(a) => {
                    for t in &a.targets {
                        self.bind_target(scope_id, t);
                    }
                    if a.targets.len() == 1
                        && let ast::Expr::Name(n) = &a.targets[0]
                    {
                        self.scopes[scope_id]
                            .values
                            .insert(n.id.to_string(), (*a.value).clone());
                    }
                }
                ast::Stmt::AnnAssign(a) => {
                    self.bind_target(scope_id, &a.target);
                    if let (ast::Expr::Name(n), Some(v)) = (&*a.target, &a.value) {
                        self.scopes[scope_id]
                            .values
                            .insert(n.id.to_string(), (**v).clone());
                    }
                }
                ast::Stmt::AugAssign(a) => {
                    self.bind_target(scope_id, &a.target);
                }
                ast::Stmt::If(i) => {
                    stack.extend(i.body.iter());
                    for clause in &i.elif_else_clauses {
                        stack.extend(clause.body.iter());
                    }
                }
                ast::Stmt::While(w) => {
                    stack.extend(w.body.iter());
                    stack.extend(w.orelse.iter());
                }
                ast::Stmt::For(f) => {
                    self.bind_target(scope_id, &f.target);
                    stack.extend(f.body.iter());
                    stack.extend(f.orelse.iter());
                }
                ast::Stmt::With(w) => {
                    for item in &w.items {
                        if let Some(ref ov) = item.optional_vars {
                            self.bind_target(scope_id, ov);
                        }
                    }
                    stack.extend(w.body.iter());
                }
                ast::Stmt::Try(t) => {
                    stack.extend(t.body.iter());
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        if let Some(ref name) = eh.name {
                            self.scopes[scope_id].shadowed.insert(name.to_string());
                        }
                        stack.extend(eh.body.iter());
                    }
                    stack.extend(t.orelse.iter());
                    stack.extend(t.finalbody.iter());
                }
                ast::Stmt::Match(m) => {
                    self.collect_match(scope_id, m, package);
                }
                _ => {}
            }
        }
    }

    fn collect_match(&mut self, scope_id: usize, m: &ast::StmtMatch, package: &[&str]) {
        self.collect_expr_walrus(scope_id, &m.subject);
        for case in &m.cases {
            self.collect_pattern(scope_id, &case.pattern);
            if let Some(ref g) = case.guard {
                self.collect_expr_walrus(scope_id, g);
            }
            self.collect_everything(scope_id, &case.body, package);
        }
    }

    fn collect_pattern(&mut self, scope_id: usize, pat: &ast::Pattern) {
        match pat {
            ast::Pattern::MatchAs(p) => {
                if let Some(ref inner) = p.pattern {
                    self.collect_pattern(scope_id, inner);
                }
                if let Some(ref name) = p.name {
                    self.scopes[scope_id].shadowed.insert(name.to_string());
                }
            }
            ast::Pattern::MatchStar(p) => {
                if let Some(ref name) = p.name {
                    self.scopes[scope_id].shadowed.insert(name.to_string());
                }
            }
            ast::Pattern::MatchMapping(p) => {
                for inner in &p.patterns {
                    self.collect_pattern(scope_id, inner);
                }
                if let Some(ref rest) = p.rest {
                    self.scopes[scope_id].shadowed.insert(rest.to_string());
                }
            }
            ast::Pattern::MatchSequence(p) => {
                for inner in &p.patterns {
                    self.collect_pattern(scope_id, inner);
                }
            }
            ast::Pattern::MatchClass(p) => {
                for inner in &p.arguments.patterns {
                    self.collect_pattern(scope_id, inner);
                }
                for kw in &p.arguments.keywords {
                    self.collect_pattern(scope_id, &kw.pattern);
                }
            }
            ast::Pattern::MatchOr(p) => {
                for inner in &p.patterns {
                    self.collect_pattern(scope_id, inner);
                }
            }
            _ => {}
        }
    }

    fn collect_expr_walrus(&mut self, scope_id: usize, expr: &ast::Expr) {
        match expr {
            ast::Expr::Named(ne) => {
                self.bind_target(scope_id, &ne.target);
                self.collect_expr_walrus(scope_id, &ne.value);
            }
            ast::Expr::Lambda(l) => {
                if let Some(ref p) = l.parameters {
                    for d in p.iter().filter_map(|x| x.default()) {
                        self.collect_expr_walrus(scope_id, d);
                    }
                }
            }
            ast::Expr::ListComp(c) => {
                for g in &c.generators {
                    self.collect_expr_walrus(scope_id, &g.iter);
                    for i in &g.ifs {
                        self.collect_expr_walrus(scope_id, i);
                    }
                }
            }
            ast::Expr::SetComp(c) => {
                for g in &c.generators {
                    self.collect_expr_walrus(scope_id, &g.iter);
                    for i in &g.ifs {
                        self.collect_expr_walrus(scope_id, i);
                    }
                }
            }
            ast::Expr::DictComp(c) => {
                for g in &c.generators {
                    self.collect_expr_walrus(scope_id, &g.iter);
                    for i in &g.ifs {
                        self.collect_expr_walrus(scope_id, i);
                    }
                }
            }
            ast::Expr::Generator(c) => {
                for g in &c.generators {
                    self.collect_expr_walrus(scope_id, &g.iter);
                    for i in &g.ifs {
                        self.collect_expr_walrus(scope_id, i);
                    }
                }
            }
            _ => {
                struct WalrusCollector<'s> {
                    arena: &'s mut ScopeArena,
                    scope_id: usize,
                }
                impl<'a, 's> Visitor<'a> for WalrusCollector<'s> {
                    fn visit_expr(&mut self, e: &'a ast::Expr) {
                        match e {
                            ast::Expr::Named(ne) => {
                                self.arena.bind_target(self.scope_id, &ne.target);
                                walk_expr(self, &ne.value);
                            }
                            ast::Expr::Lambda(l) => {
                                if let Some(ref p) = l.parameters {
                                    for d in p.iter().filter_map(|x| x.default()) {
                                        walk_expr(self, d);
                                    }
                                }
                            }
                            ast::Expr::ListComp(c) => {
                                for g in &c.generators {
                                    walk_expr(self, &g.iter);
                                    for i in &g.ifs {
                                        walk_expr(self, i);
                                    }
                                }
                            }
                            ast::Expr::SetComp(c) => {
                                for g in &c.generators {
                                    walk_expr(self, &g.iter);
                                    for i in &g.ifs {
                                        walk_expr(self, i);
                                    }
                                }
                            }
                            ast::Expr::DictComp(c) => {
                                for g in &c.generators {
                                    walk_expr(self, &g.iter);
                                    for i in &g.ifs {
                                        walk_expr(self, i);
                                    }
                                }
                            }
                            ast::Expr::Generator(c) => {
                                for g in &c.generators {
                                    walk_expr(self, &g.iter);
                                    for i in &g.ifs {
                                        walk_expr(self, i);
                                    }
                                }
                            }
                            _ => walk_expr(self, e),
                        }
                    }
                }
                let mut wc = WalrusCollector {
                    arena: self,
                    scope_id,
                };
                walk_expr(&mut wc, expr);
            }
        }
    }

    fn collect_everything(&mut self, scope_id: usize, body: &[ast::Stmt], package: &[&str]) {
        for stmt in body {
            self.collect_stmt_walrus(scope_id, stmt, package);
        }
    }

    fn collect_stmt_walrus(&mut self, scope_id: usize, stmt: &ast::Stmt, package: &[&str]) {
        match stmt {
            ast::Stmt::Import(imp) => {
                for alias in &imp.names {
                    if let Some(ref asname) = alias.asname {
                        self.bind_import(scope_id, asname.as_str(), alias.name.as_str());
                    } else {
                        let head = alias.name.split('.').next().unwrap_or(alias.name.as_str());
                        self.bind_import(scope_id, head, head);
                    }
                }
            }
            ast::Stmt::ImportFrom(imp) => {
                if let Some(base) = absolute_base(imp, package) {
                    for alias in &imp.names {
                        if alias.name.as_str() != "*" {
                            let origin = if base.is_empty() {
                                alias.name.to_string()
                            } else {
                                format!("{base}.{}", alias.name)
                            };
                            let local = alias.asname.as_deref().unwrap_or(alias.name.as_str());
                            self.bind_import(scope_id, local, &origin);
                        }
                    }
                }
            }
            ast::Stmt::FunctionDef(f) => {
                self.scopes[scope_id].shadowed.insert(f.name.to_string());
                for d in &f.decorator_list {
                    self.collect_expr_walrus(scope_id, &d.expression);
                }
                for p in f.parameters.iter().filter_map(|x| x.default()) {
                    self.collect_expr_walrus(scope_id, p);
                }
                for p in f.parameters.iter() {
                    if let Some(ann) = p.annotation() {
                        self.collect_expr_walrus(scope_id, ann);
                    }
                }
                if let Some(ref r) = f.returns {
                    self.collect_expr_walrus(scope_id, r);
                }
            }
            ast::Stmt::ClassDef(c) => {
                self.scopes[scope_id].shadowed.insert(c.name.to_string());
                for d in &c.decorator_list {
                    self.collect_expr_walrus(scope_id, &d.expression);
                }
                if let Some(ref args) = c.arguments {
                    for a in &args.args {
                        self.collect_expr_walrus(scope_id, a);
                    }
                    for k in &args.keywords {
                        self.collect_expr_walrus(scope_id, &k.value);
                    }
                }
            }
            ast::Stmt::TypeAlias(ta) => {
                self.bind_target(scope_id, &ta.name);
            }
            ast::Stmt::Assign(a) => {
                for t in &a.targets {
                    self.bind_target(scope_id, t);
                    self.collect_expr_walrus(scope_id, t);
                }
                if a.targets.len() == 1
                    && let ast::Expr::Name(n) = &a.targets[0]
                {
                    self.scopes[scope_id]
                        .values
                        .insert(n.id.to_string(), (*a.value).clone());
                }
                self.collect_expr_walrus(scope_id, &a.value);
            }
            ast::Stmt::AnnAssign(a) => {
                self.bind_target(scope_id, &a.target);
                self.collect_expr_walrus(scope_id, &a.annotation);
                if let Some(ref v) = a.value {
                    if let ast::Expr::Name(n) = &*a.target {
                        self.scopes[scope_id]
                            .values
                            .insert(n.id.to_string(), (**v).clone());
                    }
                    self.collect_expr_walrus(scope_id, v);
                }
            }
            ast::Stmt::AugAssign(a) => {
                self.bind_target(scope_id, &a.target);
                self.collect_expr_walrus(scope_id, &a.value);
            }
            ast::Stmt::For(f) => {
                self.bind_target(scope_id, &f.target);
                self.collect_expr_walrus(scope_id, &f.iter);
                self.collect_everything(scope_id, &f.body, package);
                self.collect_everything(scope_id, &f.orelse, package);
            }
            ast::Stmt::While(w) => {
                self.collect_expr_walrus(scope_id, &w.test);
                self.collect_everything(scope_id, &w.body, package);
                self.collect_everything(scope_id, &w.orelse, package);
            }
            ast::Stmt::If(i) => {
                self.collect_expr_walrus(scope_id, &i.test);
                self.collect_everything(scope_id, &i.body, package);
                for clause in &i.elif_else_clauses {
                    if let Some(ref t) = clause.test {
                        self.collect_expr_walrus(scope_id, t);
                    }
                    self.collect_everything(scope_id, &clause.body, package);
                }
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    self.collect_expr_walrus(scope_id, &item.context_expr);
                    if let Some(ref ov) = item.optional_vars {
                        self.bind_target(scope_id, ov);
                    }
                }
                self.collect_everything(scope_id, &w.body, package);
            }
            ast::Stmt::Try(t) => {
                self.collect_everything(scope_id, &t.body, package);
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(eh) = h;
                    if let Some(ref ty) = eh.type_ {
                        self.collect_expr_walrus(scope_id, ty);
                    }
                    if let Some(ref name) = eh.name {
                        self.scopes[scope_id].shadowed.insert(name.to_string());
                    }
                    self.collect_everything(scope_id, &eh.body, package);
                }
                self.collect_everything(scope_id, &t.orelse, package);
                self.collect_everything(scope_id, &t.finalbody, package);
            }
            ast::Stmt::Match(m) => self.collect_match(scope_id, m, package),
            ast::Stmt::Expr(e) => self.collect_expr_walrus(scope_id, &e.value),
            ast::Stmt::Return(r) => {
                if let Some(ref v) = r.value {
                    self.collect_expr_walrus(scope_id, v);
                }
            }
            ast::Stmt::Assert(a) => {
                self.collect_expr_walrus(scope_id, &a.test);
                if let Some(ref m) = a.msg {
                    self.collect_expr_walrus(scope_id, m);
                }
            }
            ast::Stmt::Raise(r) => {
                if let Some(ref e) = r.exc {
                    self.collect_expr_walrus(scope_id, e);
                }
                if let Some(ref c) = r.cause {
                    self.collect_expr_walrus(scope_id, c);
                }
            }
            ast::Stmt::Delete(d) => {
                for t in &d.targets {
                    self.collect_expr_walrus(scope_id, t);
                }
            }
            _ => {}
        }
    }
}

pub fn absolute_base(node: &ast::StmtImportFrom, package: &[&str]) -> Option<String> {
    if node.level == 0 {
        return Some(
            node.module
                .as_ref()
                .map(|m| m.to_string())
                .unwrap_or_default(),
        );
    }
    let drop = (node.level as usize).saturating_sub(1);
    if drop > package.len() {
        return None;
    }
    let mut parts: Vec<&str> = package[..package.len() - drop].to_vec();
    if let Some(ref m) = node.module {
        parts.push(m.as_str());
    }
    Some(parts.join("."))
}

pub fn dotted_chain(expr: &ast::Expr) -> Option<(&str, Vec<&str>)> {
    let mut attrs = Vec::new();
    let mut cur = expr;
    while let ast::Expr::Attribute(a) = cur {
        attrs.push(a.attr.as_str());
        cur = &a.value;
    }
    let ast::Expr::Name(n) = cur else {
        return None;
    };
    attrs.reverse();
    Some((n.id.as_str(), attrs))
}

pub fn parameter_names(params: &ast::Parameters) -> Vec<String> {
    let mut names = Vec::new();
    for p in params
        .posonlyargs
        .iter()
        .chain(params.args.iter())
        .chain(params.kwonlyargs.iter())
    {
        names.push(p.parameter.name.to_string());
    }
    if let Some(ref v) = params.vararg {
        names.push(v.name.to_string());
    }
    if let Some(ref k) = params.kwarg {
        names.push(k.name.to_string());
    }
    names
}

pub fn module_name_of_file(file: &str) -> String {
    let stem = file.strip_suffix(".py").unwrap_or(file);
    let parts: Vec<&str> = stem.split('/').collect();
    if parts.last() == Some(&"__init__") {
        parts[..parts.len() - 1].join(".")
    } else {
        parts.join(".")
    }
}

pub fn parse_module_imports(
    source: &str,
    file: &str,
    aliases: &FxHashMap<&str, &str>,
) -> FxHashMap<String, String> {
    let Ok(parsed) = parse_module(source) else {
        return FxHashMap::default();
    };
    let mut arena = ScopeArena::new(aliases);
    let root = arena.push(None, false);
    let pkg: Vec<&str> = match file.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').collect(),
        None => Vec::new(),
    };
    arena.collect_scope(root, parsed.suite(), &pkg, source.contains(":="));
    arena.scopes.swap_remove(root).imports
}

fn parse_module_bindings(source: &str, file: &str) -> Bindings {
    let Ok(parsed) = parse_module(source) else {
        return Bindings::dynamic_empty();
    };
    let body = parsed.suite();
    let defined = FxHashSet::default();
    let imported = FxHashSet::default();
    let all_names = FxHashSet::default();
    let dynamic = false;

    struct ModWalker {
        defined: FxHashSet<String>,
        imported: FxHashSet<String>,
        all_names: FxHashSet<String>,
        dynamic: bool,
    }
    impl ModWalker {
        fn collect_all(&mut self, value: &ast::Expr) {
            let elts = match value {
                ast::Expr::List(l) => l.elts.as_slice(),
                ast::Expr::Tuple(t) => t.elts.as_slice(),
                ast::Expr::Set(s) => s.elts.as_slice(),
                _ => return,
            };
            for e in elts {
                if let ast::Expr::StringLiteral(sl) = e {
                    self.all_names.insert(sl.value.to_str().to_string());
                }
            }
        }
        fn collect_globals(&mut self, stmts: &[ast::Stmt]) {
            struct GlobalFinder<'a>(&'a mut FxHashSet<String>);
            impl<'s, 'a> Visitor<'s> for GlobalFinder<'a> {
                fn visit_stmt(&mut self, s: &'s ast::Stmt) {
                    if let ast::Stmt::Global(g) = s {
                        for n in &g.names {
                            self.0.insert(n.to_string());
                        }
                    } else {
                        walk_stmt(self, s);
                    }
                }
            }
            let mut gf = GlobalFinder(&mut self.defined);
            for s in stmts {
                gf.visit_stmt(s);
            }
        }
        fn record_store_target(&mut self, expr: &ast::Expr) {
            match expr {
                ast::Expr::Name(n) => {
                    self.defined.insert(n.id.to_string());
                }
                ast::Expr::Tuple(t) => {
                    for e in &t.elts {
                        self.record_store_target(e);
                    }
                }
                ast::Expr::List(l) => {
                    for e in &l.elts {
                        self.record_store_target(e);
                    }
                }
                ast::Expr::Starred(s) => self.record_store_target(&s.value),
                _ => {}
            }
        }
        fn record_pat(&mut self, pat: &ast::Pattern) {
            match pat {
                ast::Pattern::MatchAs(p) => {
                    if let Some(ref inner) = p.pattern {
                        self.record_pat(inner);
                    }
                    if let Some(ref n) = p.name {
                        self.defined.insert(n.to_string());
                    }
                }
                ast::Pattern::MatchStar(p) => {
                    if let Some(ref n) = p.name {
                        self.defined.insert(n.to_string());
                    }
                }
                ast::Pattern::MatchMapping(p) => {
                    for inner in &p.patterns {
                        self.record_pat(inner);
                    }
                    if let Some(ref r) = p.rest {
                        self.defined.insert(r.to_string());
                    }
                }
                ast::Pattern::MatchSequence(p) => {
                    for inner in &p.patterns {
                        self.record_pat(inner);
                    }
                }
                ast::Pattern::MatchClass(p) => {
                    for inner in &p.arguments.patterns {
                        self.record_pat(inner);
                    }
                    for kw in &p.arguments.keywords {
                        self.record_pat(&kw.pattern);
                    }
                }
                ast::Pattern::MatchOr(p) => {
                    for inner in &p.patterns {
                        self.record_pat(inner);
                    }
                }
                _ => {}
            }
        }
    }
    impl<'a> Visitor<'a> for ModWalker {
        fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
            match stmt {
                ast::Stmt::FunctionDef(f) => {
                    self.defined.insert(f.name.to_string());
                    if f.name.as_str() == "__getattr__" {
                        self.dynamic = true;
                    }
                    self.collect_globals(&f.body);
                }
                ast::Stmt::ClassDef(c) => {
                    self.defined.insert(c.name.to_string());
                }
                ast::Stmt::Import(imp) => {
                    for a in &imp.names {
                        let name = a
                            .asname
                            .as_deref()
                            .unwrap_or(a.name.as_str())
                            .split('.')
                            .next()
                            .unwrap_or("");
                        if !name.is_empty() {
                            self.imported.insert(name.to_string());
                        }
                    }
                }
                ast::Stmt::ImportFrom(imp) => {
                    for a in &imp.names {
                        if a.name.as_str() == "*" {
                            self.dynamic = true;
                        }
                        let name = a.asname.as_deref().unwrap_or(a.name.as_str());
                        self.imported.insert(name.to_string());
                    }
                }
                ast::Stmt::Assign(a) => {
                    let is_all = a
                        .targets
                        .iter()
                        .any(|t| matches!(t, ast::Expr::Name(n) if n.id.as_str() == "__all__"));
                    if is_all {
                        self.collect_all(&a.value);
                    }
                    for t in &a.targets {
                        self.record_store_target(t);
                    }
                    walk_expr(self, &a.value);
                }
                ast::Stmt::AnnAssign(a) => {
                    if let ast::Expr::Name(n) = &*a.target
                        && n.id.as_str() == "__all__"
                        && let Some(ref v) = a.value
                    {
                        self.collect_all(v);
                    }
                    self.record_store_target(&a.target);
                    if let Some(ref v) = a.value {
                        walk_expr(self, v);
                    }
                }
                ast::Stmt::AugAssign(a) => {
                    self.record_store_target(&a.target);
                    walk_expr(self, &a.value);
                }
                ast::Stmt::For(f) => {
                    self.record_store_target(&f.target);
                    walk_expr(self, &f.iter);
                    for s in &f.body {
                        self.visit_stmt(s);
                    }
                    for s in &f.orelse {
                        self.visit_stmt(s);
                    }
                }
                ast::Stmt::With(w) => {
                    for i in &w.items {
                        walk_expr(self, &i.context_expr);
                        if let Some(ref ov) = i.optional_vars {
                            self.record_store_target(ov);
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
                        if let Some(ref n) = eh.name {
                            self.defined.insert(n.to_string());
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
                    walk_expr(self, &m.subject);
                    for c in &m.cases {
                        self.record_pat(&c.pattern);
                        if let Some(ref g) = c.guard {
                            walk_expr(self, g);
                        }
                        for s in &c.body {
                            self.visit_stmt(s);
                        }
                    }
                }
                _ => walk_stmt(self, stmt),
            }
        }
        fn visit_expr(&mut self, expr: &'a ast::Expr) {
            if let ast::Expr::Lambda(_) = expr {
                return;
            }
            if let ast::Expr::Call(c) = expr
                && let ast::Expr::Name(n) = &*c.func
                && n.id.as_str() == "globals"
            {
                self.dynamic = true;
            }
            walk_expr(self, expr);
        }
    }

    let mut walker = ModWalker {
        defined,
        imported,
        all_names,
        dynamic,
    };
    for s in body {
        walker.visit_stmt(s);
    }
    if file.ends_with("__init__.py") {
        walker.defined.insert("__path__".to_string());
    }
    let names: FxHashSet<String> = walker.defined.union(&walker.imported).cloned().collect();

    let empty_aliases = FxHashMap::default();
    let mut arena = ScopeArena::new(&empty_aliases);
    let root = arena.push(None, false);
    let pkg: Vec<&str> = match file.rsplit_once('/') {
        Some((dir, _)) => dir.split('/').collect(),
        None => Vec::new(),
    };
    arena.collect_scope(root, body, &pkg, false);

    // class facts
    let module = module_name_of_file(file);
    let local_classes: FxHashSet<String> = body
        .iter()
        .filter_map(|s| match s {
            ast::Stmt::ClassDef(c) => Some(c.name.to_string()),
            _ => None,
        })
        .collect();
    let expr_tail = |e: &ast::Expr| -> String {
        let target = match e {
            ast::Expr::Subscript(sub) => &*sub.value,
            other => other,
        };
        match dotted_chain(target) {
            Some((base, attrs)) => attrs.last().copied().unwrap_or(base).to_string(),
            None => String::new(),
        }
    };
    let mut classes = Vec::new();
    for s in body {
        let ast::Stmt::ClassDef(c) = s else {
            continue;
        };
        let mut methods = FxHashSet::default();
        let mut is_abs = false;
        for st in &c.body {
            if let ast::Stmt::FunctionDef(f) = st {
                let n = f.name.as_str();
                if !(n.starts_with("__") && n.ends_with("__")) {
                    methods.insert(n.to_string());
                }
                if f.decorator_list
                    .iter()
                    .any(|d| expr_tail(&d.expression) == "abstractmethod")
                {
                    is_abs = true;
                }
            }
        }
        let mut bases = Vec::new();
        if let Some(ref args) = c.arguments {
            for base in &args.args {
                let tail = expr_tail(base);
                if tail == "Protocol" || tail == "ABC" {
                    is_abs = true;
                }
                let target = match base {
                    ast::Expr::Subscript(sub) => &*sub.value,
                    other => other,
                };
                if let Some((bn, attrs)) = dotted_chain(target) {
                    let origin = arena.find(root, bn).0.or_else(|| {
                        if local_classes.contains(bn) {
                            Some(format!("{module}.{bn}"))
                        } else {
                            None
                        }
                    });
                    if let Some(o) = origin {
                        let full = if attrs.is_empty() {
                            o
                        } else {
                            format!("{o}.{}", attrs.join("."))
                        };
                        bases.push(full);
                    }
                }
            }
            for kw in &args.keywords {
                if kw.arg.as_deref() == Some("metaclass") && expr_tail(&kw.value) == "ABCMeta" {
                    is_abs = true;
                }
            }
        }
        classes.push(ClassFacts {
            module: module.clone(),
            name: c.name.to_string(),
            methods,
            abstract_: is_abs,
            bases,
            file: file.to_string(),
        });
    }

    let mut strings = Vec::new();
    for (name, val) in &arena.scopes[root].values {
        if arena.scopes[root].stores.get(name).copied() == Some(1)
            && !arena.scopes[root].imports.contains_key(name)
            && let ast::Expr::StringLiteral(sl) = val
        {
            strings.push((name.clone(), sl.value.to_str().to_string()));
        }
    }
    let reexports: Vec<(String, String)> = arena.scopes[root]
        .imports
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    Bindings {
        names,
        dynamic: walker.dynamic,
        defined: walker.defined,
        imported: walker.imported,
        all_names: walker.all_names,
        classes,
        reexports,
        strings,
    }
}
