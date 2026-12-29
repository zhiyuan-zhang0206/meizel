use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_resolver::{
    ResolveOptions, ResolverGeneric, TsconfigDiscovery, TsconfigOptions, TsconfigReferences,
};
use oxc_semantic::{Scoping, SemanticBuilder, SymbolId};
use oxc_span::{GetSpan, SourceType, Span};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{
    Acquisition, AnyCollaboratorSite, Code, EnumSubsetUse, Fact, FactKind, FileScan, Language,
    Patch, Problem, PurityItem, Restricted, TypeCastSite, is_test_file,
};
use crate::ts_config::TsConfig;
use crate::ts_workspace::Workspace;
use crate::universe::Universe;

const GLOBAL_OBJECTS: &[&str] = &["globalThis", "window", "self", "global"];
const REWRITING_CALLS: &[&str] = &[
    "Object.defineProperty",
    "Object.defineProperties",
    "Object.setPrototypeOf",
    "Object.assign",
    "Reflect.defineProperty",
    "Reflect.set",
    "Reflect.setPrototypeOf",
    "Reflect.deleteProperty",
];
const INDEX_FILES: &[&str] = &["index.ts", "index.tsx", "index.mts", "index.cts"];

fn browser_read_kind(name: &str) -> Option<(&'static str, String)> {
    for base in ["", "window.", "globalThis.", "self."] {
        for (key, kind) in [
            ("location", "environ"),
            ("localStorage", "environ"),
            ("sessionStorage", "environ"),
            ("navigator", "platform"),
            ("matchMedia", "platform"),
            ("document.location", "environ"),
            ("document.cookie", "environ"),
        ] {
            let full = format!("{base}{key}");
            if name == full || name.starts_with(&format!("{full}.")) {
                return Some((kind, full));
            }
        }
    }
    None
}

fn ts_read_kind(name: &str) -> Option<(&'static str, &'static str)> {
    for (prefix, kind) in [
        ("process.env", "environ"),
        ("process.pid", "pid"),
        ("process.ppid", "pid"),
        ("process.platform", "platform"),
        ("process.arch", "platform"),
    ] {
        if name == prefix || name.starts_with(&format!("{prefix}.")) {
            return Some((kind, prefix));
        }
    }
    None
}

fn ts_call_kind(name: &str) -> Option<&'static str> {
    match name {
        "Date.now" | "Date" => Some("clock"),
        "Math.random"
        | "crypto.randomUUID"
        | "crypto.getRandomValues"
        | "crypto.randomBytes"
        | "crypto.randomInt" => Some("random"),
        "process.cwd" => Some("cwd"),
        "os.homedir" => Some("home"),
        "os.platform" | "os.hostname" => Some("platform"),
        "process.getuid" | "process.getgid" => Some("pid"),
        _ => None,
    }
}

#[path = "ts_dependency_scan.rs"]
mod dependency_scan;
pub(crate) use dependency_scan::{
    RawSources, SourceDependencies, TypeScriptDependencies, discover_typescript_tests,
    scan_dependencies, scan_source,
};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum ModuleConditions {
    Lint,
    Types,
    Import,
    Require,
}

type TsResolver = ResolverGeneric<Workspace>;
type ResolverCache = FxHashMap<(Option<PathBuf>, ModuleConditions), Arc<TsResolver>>;

struct TsResolverCtx<'u> {
    universe: &'u Universe,
    root: PathBuf,
    canon_root: PathBuf,
    workspace: Workspace,
    resolvers: Mutex<ResolverCache>,
    snapshot: bool,
    project_owners: FxHashMap<String, Vec<PathBuf>>,
    config_aliases: Vec<(String, String)>,
}

impl<'u> TsResolverCtx<'u> {
    fn new(universe: &'u Universe, config: &TsConfig) -> Self {
        let root = universe.root.clone();
        let canon_root = std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        Self {
            universe,
            root,
            canon_root,
            workspace: Workspace::discover(universe, &config.package_dirs),
            resolvers: Mutex::default(),
            snapshot: false,
            project_owners: FxHashMap::default(),
            config_aliases: config
                .aliases
                .iter()
                .map(|(pattern, target)| {
                    if pattern.ends_with('/') {
                        (format!("{pattern}*"), format!("{target}*"))
                    } else {
                        (pattern.clone(), target.clone())
                    }
                })
                .collect(),
        }
    }

    fn nearest_tsconfig(&self, importer_abs: &Path) -> Option<PathBuf> {
        let mut dir = importer_abs.parent()?;
        while dir == self.root || dir.starts_with(&self.root) {
            let cand = dir.join("tsconfig.json");
            let rel = cand
                .strip_prefix(&self.root)
                .ok()
                .map(|p| p.to_string_lossy().replace('\\', "/"));
            if rel.is_some_and(|r| self.universe.files.contains(&r))
                || (!self.snapshot && cand.is_file())
            {
                return Some(cand);
            }
            if dir == self.root {
                break;
            }
            dir = dir.parent()?;
        }
        None
    }

    fn resolver(&self, importer: &Path) -> Arc<TsResolver> {
        self.resolver_for(importer, ModuleConditions::Lint)
    }

    fn resolver_for(&self, importer: &Path, conditions: ModuleConditions) -> Arc<TsResolver> {
        let tsconfig = self.nearest_tsconfig(importer).or_else(|| {
            self.relative(importer)
                .and_then(|path| self.project_owners.get(&path)?.first().cloned())
        });
        self.resolver_for_config(tsconfig, conditions)
    }

    fn resolver_for_config(
        &self,
        tsconfig: Option<PathBuf>,
        conditions: ModuleConditions,
    ) -> Arc<TsResolver> {
        let mut cache = self.resolvers.lock().unwrap();
        Arc::clone(
            cache
                .entry((tsconfig.clone(), conditions))
                .or_insert_with(|| Arc::new(self.build_resolver(tsconfig, conditions))),
        )
    }

    fn build_resolver(
        &self,
        tsconfig: Option<PathBuf>,
        conditions: ModuleConditions,
    ) -> TsResolver {
        let (condition_names, main_fields): (&[&str], &[&str]) = match conditions {
            ModuleConditions::Lint => (
                &["types", "import", "require", "default"],
                &["types", "typings", "main"],
            ),
            ModuleConditions::Types => (
                &["types", "import", "default"],
                &["types", "typings", "main"],
            ),
            ModuleConditions::Import => (&["import", "default"], &["main"]),
            ModuleConditions::Require => (&["require", "node", "default"], &["main"]),
        };
        let opts = ResolveOptions {
            tsconfig: tsconfig.map(|config_file| {
                TsconfigDiscovery::Manual(TsconfigOptions {
                    config_file,
                    references: TsconfigReferences::Auto,
                })
            }),
            extensions: vec![
                ".ts".to_string(),
                ".tsx".to_string(),
                ".mts".to_string(),
                ".cts".to_string(),
                ".d.ts".to_string(),
                ".d.mts".to_string(),
                ".d.cts".to_string(),
                ".js".to_string(),
                ".jsx".to_string(),
                ".mjs".to_string(),
                ".cjs".to_string(),
                ".json".to_string(),
            ],
            extension_alias: vec![
                (
                    ".js".to_string(),
                    vec![
                        ".ts".to_string(),
                        ".tsx".to_string(),
                        ".d.ts".to_string(),
                        ".js".to_string(),
                    ],
                ),
                (
                    ".jsx".to_string(),
                    vec![".tsx".to_string(), ".d.ts".to_string(), ".jsx".to_string()],
                ),
                (
                    ".mjs".to_string(),
                    vec![".mts".to_string(), ".d.mts".to_string(), ".mjs".to_string()],
                ),
                (
                    ".cjs".to_string(),
                    vec![".cts".to_string(), ".d.cts".to_string(), ".cjs".to_string()],
                ),
            ],
            condition_names: condition_names.iter().map(|s| (*s).to_owned()).collect(),
            main_fields: main_fields.iter().map(|s| (*s).to_owned()).collect(),
            ..ResolveOptions::default()
        };
        TsResolver::new_with_file_system(self.workspace.clone(), opts)
    }

    fn resolve(&self, spec: &str, importer_rel: &str) -> Option<String> {
        self.resolve_with(spec, importer_rel, ModuleConditions::Lint)
    }

    fn resolve_with(
        &self,
        spec: &str,
        importer_rel: &str,
        conditions: ModuleConditions,
    ) -> Option<String> {
        let importer = self.root.join(importer_rel);
        let resolver = self.resolver_for(&importer, conditions);
        self.resolve_module(spec, &importer, &resolver)
    }

    fn resolve_module(&self, spec: &str, importer: &Path, resolver: &TsResolver) -> Option<String> {
        let clean = clean_specifier(spec);
        let alias = self
            .config_aliases
            .iter()
            .filter_map(|(pattern, target)| {
                alias_match(pattern, clean)
                    .map(|(priority, matched)| (priority, target.replace('*', matched)))
            })
            .max_by_key(|(priority, _)| *priority);
        let resolved = alias
            .and_then(|(_, target)| {
                resolver
                    .resolve_file(importer, self.root.join(target).to_str()?)
                    .ok()
            })
            .or_else(|| resolver.resolve_file(importer, clean).ok());
        if let Some(resolved) = resolved {
            let path = resolved.full_path();
            // The resolver may preserve the logical leaf while following a workspace link.
            let source = self
                .snapshot
                .then(|| self.workspace.snapshot_source(&path))
                .flatten();
            return self.relative(source.as_deref().unwrap_or(&path));
        }
        // Non-code assets are graph targets too.
        if clean.starts_with('.') {
            let relative = self.relative(&normalize_join(importer.parent()?, clean))?;
            return self.universe.files.contains(&relative).then_some(relative);
        }
        None
    }

    fn relative(&self, path: &Path) -> Option<String> {
        path.strip_prefix(&self.root)
            .or_else(|_| path.strip_prefix(&self.canon_root))
            .ok()
            .map(|path| path.to_string_lossy().replace('\\', "/"))
    }

    fn local_specifier(&self, spec: &str, importer_rel: &str) -> bool {
        let spec = clean_specifier(spec);
        if spec.starts_with('.') || (self.snapshot && spec.starts_with('/')) {
            let directory = self.root.join(crate::model::parent_of(importer_rel));
            let target = if spec.starts_with('/') {
                PathBuf::from(spec)
            } else {
                normalize_join(&directory, spec)
            };
            return !self.snapshot || !self.workspace.external_path(&target);
        }
        if spec.starts_with('#') || self.workspace.owns(spec) {
            return true;
        }
        if self.config_aliases.iter().any(|(pattern, target)| {
            alias_match(pattern, spec).is_some_and(|(_, matched)| {
                !self.snapshot
                    || !self
                        .workspace
                        .external_path(&normalize_join(&self.root, &target.replace('*', matched)))
            })
        }) {
            return true;
        }
        let importer = self.root.join(importer_rel);
        self.config_local_specifier(&self.resolver(&importer), &importer, spec)
    }

    fn config_local_specifier(&self, resolver: &TsResolver, importer: &Path, spec: &str) -> bool {
        resolver
            .find_tsconfig(importer)
            .ok()
            .flatten()
            .is_some_and(|config| {
                let options = &config.compiler_options;
                let alias = options.paths.as_ref().is_some_and(|paths| {
                    paths.iter().any(|(pattern, targets)| {
                        alias_match(pattern, spec).is_some_and(|(_, matched)| {
                            !self.snapshot
                                || targets.iter().any(|target| {
                                    let path = target.to_string_lossy().replace('*', matched);
                                    !self.workspace.external_path(&PathBuf::from(path))
                                })
                        })
                    })
                });
                let base_url = self.snapshot
                    && spec.split_once('/').is_some_and(|(prefix, _)| {
                        options
                            .base_url
                            .as_ref()
                            .and_then(|base| self.relative(&base.join(prefix)))
                            .is_some_and(|directory| self.universe.dirs.contains(&directory))
                    });
                alias || base_url
            })
    }
}

pub(crate) fn clean_specifier(spec: &str) -> &str {
    let offset = usize::from(spec.starts_with('#'));
    let suffix = spec[offset..]
        .find(['?', '#'])
        .map_or(spec.len(), |index| offset + index);
    &spec[..suffix]
}

fn alias_match<'a>(pattern: &str, spec: &'a str) -> Option<(usize, &'a str)> {
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        let matched = spec.strip_prefix(prefix)?.strip_suffix(suffix)?;
        return Some((prefix.len(), matched));
    }
    (pattern == spec).then_some((usize::MAX, ""))
}

fn normalize_join(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone)]
struct BindingOrigin {
    target: String,
    first_party: bool,
    spec: String,
    member: String,
    #[allow(dead_code)]
    unresolved: bool,
}

struct LineTable {
    starts: Vec<usize>,
}

impl LineTable {
    fn new(src: &str) -> Self {
        let mut starts = vec![0];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                starts.push(i + 1);
            }
        }
        Self { starts }
    }
    fn line_of(&self, offset: u32) -> usize {
        let off = offset as usize;
        match self.starts.binary_search(&off) {
            Ok(idx) => idx + 1,
            Err(idx) => idx,
        }
    }
    fn col_of(&self, offset: u32) -> usize {
        let line = self.line_of(offset);
        let line_start = self.starts.get(line - 1).copied().unwrap_or(0);
        (offset as usize).saturating_sub(line_start)
    }
}

pub fn extract_ts_enums(path: &str, text: &str) -> Vec<String> {
    if !text.contains("enum") {
        return Vec::new();
    }
    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or_default();
    let ret = Parser::new(&alloc, text, st).parse();
    let mut enums = BTreeSet::new();
    for stmt in &ret.program.body {
        match stmt {
            Statement::TSEnumDeclaration(e) => {
                enums.insert(e.id.name.to_string());
            }
            Statement::ExportNamedDeclaration(exp) => {
                if let Some(Declaration::TSEnumDeclaration(e)) = &exp.declaration {
                    enums.insert(e.id.name.to_string());
                }
            }
            _ => {}
        }
    }
    enums.into_iter().collect()
}

pub fn scan_typescript_subset_from_texts(
    universe: &Universe,
    loaded_ts: &[(String, String)],
    config: &TsConfig,
    enum_defs: &FxHashMap<String, FxHashSet<String>>,
) -> BTreeMap<String, FileScan> {
    if loaded_ts.is_empty() {
        return BTreeMap::new();
    }
    let resolver = TsResolverCtx::new(universe, config);
    let results: Vec<(String, FileScan)> = loaded_ts
        .par_iter()
        .map(|(path, text)| {
            let scan = scan_one_ts(path, text, config, &resolver, enum_defs);
            (path.clone(), scan)
        })
        .collect();
    let mut out = BTreeMap::new();
    for (p, s) in results {
        out.insert(p, s);
    }
    out
}

pub fn scan_typescript_files(
    universe: &Universe,
    paths: &[String],
    config: &TsConfig,
) -> Result<BTreeMap<String, FileScan>, String> {
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }

    let ts_texts: Vec<Result<(String, String), String>> = paths
        .par_iter()
        .map(|path| {
            let text = universe
                .load_text(path)
                .map_err(|e| format!("{path}: cannot read: {e}"))?;
            Ok((path.clone(), text))
        })
        .collect();
    let mut loaded_ts = Vec::with_capacity(ts_texts.len());
    for item in ts_texts {
        loaded_ts.push(item?);
    }

    // Pre-pass: collect declared enum names per tracked TS file for cross-file subset checks
    let enum_defs: FxHashMap<String, FxHashSet<String>> = loaded_ts
        .par_iter()
        .filter_map(|(path, text)| {
            let enums = extract_ts_enums(path, text);
            (!enums.is_empty()).then(|| (path.clone(), enums.into_iter().collect()))
        })
        .collect();

    Ok(scan_typescript_subset_from_texts(
        universe, &loaded_ts, config, &enum_defs,
    ))
}

fn scan_one_ts(
    path: &str,
    source: &str,
    config: &TsConfig,
    resolver: &TsResolverCtx<'_>,
    enum_defs: &FxHashMap<String, FxHashSet<String>>,
) -> FileScan {
    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or_default();
    let ret = Parser::new(&alloc, source, st).parse();
    let semantic = SemanticBuilder::new().build(&ret.program).semantic;
    let scoping = semantic.scoping();
    let lines = LineTable::new(source);
    let test = is_test_file(path);

    let mut scan = FileScan::empty(path.to_string(), Language::TypeScript);
    let mut bindings: FxHashMap<SymbolId, BindingOrigin> = FxHashMap::default();
    let mut const_literals: FxHashSet<SymbolId> = FxHashSet::default();
    let mut literal_type_aliases: FxHashSet<String> = FxHashSet::default();

    // Pass 1: collect imports (always), then full semantics & restricted only for files in scopes
    let full = config.scopes.is_empty()
        || config
            .scopes
            .iter()
            .any(|prefix| crate::model::within(path, prefix));

    let mut ctx = TsCtx {
        path,
        source,
        config,
        resolver,
        scoping,
        lines: &lines,
        test,
        scan: &mut scan,
        bindings: &mut bindings,
        const_literals: &mut const_literals,
        literal_type_aliases: &mut literal_type_aliases,
        enum_defs,
        owner_stack: Vec::new(),
        exported_behavioral: 0,
        exported_decl_spans: FxHashSet::default(),
        in_full_scope: full,
    };
    ctx.collect_top_imports(&ret.program);
    ctx.collect_dynamic_imports(&ret.program);
    if full {
        ctx.collect_literal_type_aliases(&ret.program);
        ctx.collect_literal_consts(&ret.program);
        ctx.check_top_statements(&ret.program);
        ctx.visit_program(&ret.program);
    }

    if !config.scopes.is_empty() {
        ctx.scan.facts.retain(|fact| {
            config
                .scopes
                .iter()
                .any(|prefix| crate::model::within(&fact.dst, prefix))
        });
    }

    // Deduplicate facts & diagnostics preserving order (matches producer.mjs line 29)
    {
        let mut seen_f = FxHashSet::default();
        ctx.scan.facts.retain(|f| seen_f.insert(f.clone()));
        let mut seen_a = FxHashSet::default();
        ctx.scan.ambient.retain(|a| seen_a.insert(a.clone()));
        let mut seen_r = FxHashSet::default();
        ctx.scan
            .restricted
            .retain(|r| seen_r.insert((r.line, r.form.clone(), r.detail.clone())));
        let mut seen_p = FxHashSet::default();
        ctx.scan
            .patches
            .retain(|p| seen_p.insert((p.line, p.form.clone(), p.target.clone(), p.code)));
        let mut seen_pu = FxHashSet::default();
        ctx.scan
            .purity
            .retain(|p| seen_pu.insert((p.line, p.code, p.key.clone(), p.message.clone())));
        let mut seen_pr = FxHashSet::default();
        ctx.scan
            .problems
            .retain(|p| seen_pr.insert((p.line, p.code, p.message.clone())));
        let mut seen_c = FxHashSet::default();
        ctx.scan
            .type_casts
            .retain(|c| seen_c.insert((c.line, c.column, c.qualname.clone())));
        let mut seen_an = FxHashSet::default();
        ctx.scan.any_collaborators.retain(|a| {
            seen_an.insert((
                a.line,
                a.column,
                a.qualname.clone(),
                a.slot.clone(),
                a.role.clone(),
            ))
        });
        let mut seen_es = FxHashSet::default();
        ctx.scan
            .enum_subsets
            .retain(|e| seen_es.insert((e.line, e.cls_name.clone(), e.members.clone())));
    }

    let file_name = crate::model::basename(path);
    if full
        && !test
        && !INDEX_FILES.contains(&file_name)
        && ctx.exported_behavioral > config.max_public_symbols
    {
        ctx.scan.purity.push(PurityItem {
            line: 1,
            code: Code::WidePublicSurface,
            key: "__all__".to_string(),
            message: format!(
                "{path} exports {} behavioral symbols (max {})",
                ctx.exported_behavioral, config.max_public_symbols
            ),
            hint: "split cohesive responsibilities or narrow the exported surface".to_string(),
        });
    }

    scan
}

struct TsRef {
    binding: Option<BindingOrigin>,
    parts: Vec<String>,
    root_text: String,
    canonical: String,
    global: bool,
    local: bool,
}

struct TsCtx<'a, 'u> {
    path: &'a str,
    source: &'a str,
    config: &'a TsConfig,
    resolver: &'a TsResolverCtx<'u>,
    scoping: &'a Scoping,
    lines: &'a LineTable,
    test: bool,
    scan: &'a mut FileScan,
    bindings: &'a mut FxHashMap<SymbolId, BindingOrigin>,
    const_literals: &'a mut FxHashSet<SymbolId>,
    literal_type_aliases: &'a mut FxHashSet<String>,
    enum_defs: &'a FxHashMap<String, FxHashSet<String>>,
    owner_stack: Vec<String>,
    exported_behavioral: usize,
    exported_decl_spans: FxHashSet<Span>,
    #[allow(dead_code)]
    in_full_scope: bool,
}

impl<'a, 'u> TsCtx<'a, 'u> {
    fn text(&self, span: Span) -> &str {
        &self.source[span.start as usize..span.end as usize]
    }

    fn owner(&self) -> String {
        if self.owner_stack.is_empty() {
            "<module>".to_string()
        } else {
            self.owner_stack.join(".")
        }
    }

    fn add_effect(&mut self, offset: u32, name: &str) {
        let ow = self.owner();
        self.scan.purity.push(PurityItem {
            line: self.lines.line_of(offset),
            code: Code::ImpureCall,
            key: format!("{ow}#{name}"),
            message: format!("`{ow}` performs an effectful operation `{name}`"),
            hint: "move I/O, timers and stateful hooks to an explicit boundary".to_string(),
        });
    }

    fn record_import_spec(
        &mut self,
        spec: &str,
        offset: u32,
        names: Vec<String>,
        kind: FactKind,
    ) -> BindingOrigin {
        if let Some(dst) = self.resolver.resolve(spec, self.path)
            && self.resolver.universe.files.contains(&dst)
        {
            if dst != self.path {
                self.scan.facts.push(Fact {
                    src: self.path.to_string(),
                    dst: dst.clone(),
                    line: self.lines.line_of(offset),
                    kind,
                    names,
                    detail: format!("{} from \"{}\"", kind.as_str(), spec),
                });
            }
            return BindingOrigin {
                target: dst,
                first_party: true,
                spec: spec.to_string(),
                member: String::new(),
                unresolved: false,
            };
        }
        if self.resolver.local_specifier(spec, self.path) {
            self.scan.problems.push(Problem {
                line: self.lines.line_of(offset),
                code: Code::UnresolvedImport,
                message: format!(
                    "cannot resolve first-party TypeScript import {}",
                    serde_json::to_string(spec).unwrap_or_else(|_| format!("\"{spec}\""))
                ),
            });
            return BindingOrigin {
                target: spec.to_string(),
                first_party: false,
                spec: spec.to_string(),
                member: String::new(),
                unresolved: true,
            };
        }
        BindingOrigin {
            target: spec.to_string(),
            first_party: false,
            spec: spec.to_string(),
            member: String::new(),
            unresolved: false,
        }
    }

    fn bind_ident(&mut self, id: &BindingIdentifier<'_>, origin: &BindingOrigin, member: &str) {
        if let Some(sym_id) = id.symbol_id.get() {
            let mut b = origin.clone();
            b.member = member.to_string();
            self.bindings.insert(sym_id, b);
        }
    }

    fn collect_top_imports(&mut self, program: &Program<'_>) {
        for stmt in &program.body {
            match stmt {
                Statement::ImportDeclaration(imp) => {
                    let mut names = Vec::new();
                    if let Some(ref specs) = imp.specifiers {
                        for sp in specs {
                            if let ImportDeclarationSpecifier::ImportSpecifier(s) = sp {
                                names.push(s.imported.name().to_string());
                            }
                        }
                    }
                    let origin = self.record_import_spec(
                        imp.source.value.as_str(),
                        imp.span.start,
                        names,
                        FactKind::Import,
                    );
                    if let Some(ref specs) = imp.specifiers {
                        for sp in specs {
                            match sp {
                                ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => {
                                    self.bind_ident(&s.local, &origin, "default");
                                }
                                ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => {
                                    self.bind_ident(&s.local, &origin, "");
                                }
                                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                    self.bind_ident(&s.local, &origin, s.imported.name().as_str());
                                }
                            }
                        }
                    }
                }
                Statement::ExportNamedDeclaration(exp) => {
                    if let Some(ref src) = exp.source {
                        let names: Vec<String> = exp
                            .specifiers
                            .iter()
                            .map(|s| s.local.name().to_string())
                            .collect();
                        self.record_import_spec(
                            src.value.as_str(),
                            exp.span.start,
                            names,
                            FactKind::Import,
                        );
                    }
                    if let Some(ref decl) = exp.declaration {
                        self.exported_decl_spans.insert(decl.span());
                        match decl {
                            Declaration::FunctionDeclaration(_) => {
                                self.exported_behavioral += 1;
                            }
                            Declaration::ClassDeclaration(c) => {
                                let name = c.id.as_ref().map(|i| i.name.as_str()).unwrap_or("");
                                if !name.ends_with("Error")
                                    && c.body
                                        .body
                                        .iter()
                                        .any(|el| matches!(el, ClassElement::MethodDefinition(_)))
                                {
                                    self.exported_behavioral += 1;
                                }
                            }
                            Declaration::VariableDeclaration(v) => {
                                for d in &v.declarations {
                                    if let Some(ref init) = d.init
                                        && is_fn_expr(strip_transparent(init))
                                    {
                                        self.exported_behavioral += 1;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Statement::ExportAllDeclaration(exp) => {
                    self.record_import_spec(
                        exp.source.value.as_str(),
                        exp.span.start,
                        Vec::new(),
                        FactKind::Import,
                    );
                    if self.in_full_scope && exp.exported.is_none() {
                        self.scan.restricted.push(Restricted {
                            line: self.lines.line_of(exp.span.start),
                            form: "export *".to_string(),
                            detail: self.text(exp.source.span).to_string(),
                        });
                    }
                }
                Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(_) => {
                        self.exported_behavioral += 1;
                    }
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                        let name = c.id.as_ref().map(|i| i.name.as_str()).unwrap_or("");
                        if !name.ends_with("Error")
                            && c.body
                                .body
                                .iter()
                                .any(|el| matches!(el, ClassElement::MethodDefinition(_)))
                        {
                            self.exported_behavioral += 1;
                        }
                    }
                    _ => {}
                },
                Statement::TSImportEqualsDeclaration(imp) => {
                    if let TSModuleReference::ExternalModuleReference(ext) = &imp.module_reference {
                        let origin = self.record_import_spec(
                            ext.expression.value.as_str(),
                            imp.span.start,
                            Vec::new(),
                            FactKind::Import,
                        );
                        self.bind_ident(&imp.id, &origin, "");
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_dynamic_imports(&mut self, program: &Program<'_>) {
        // Only needed for import-sources files where visit_program isn't run; full-scope files
        // handle dynamic import()/require() during visit_expr so we avoid duplicates.
        if self.in_full_scope {
            return;
        }
        for stmt in &program.body {
            self.scan_dynamic_stmt(stmt);
        }
    }

    fn scan_dynamic_stmt(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.scan_dynamic_stmt(s);
                }
            }
            Statement::ExpressionStatement(e) => self.scan_dynamic_expr(&e.expression),
            Statement::ReturnStatement(r) => {
                if let Some(ref a) = r.argument {
                    self.scan_dynamic_expr(a);
                }
            }
            Statement::IfStatement(i) => {
                self.scan_dynamic_expr(&i.test);
                self.scan_dynamic_stmt(&i.consequent);
                if let Some(ref a) = i.alternate {
                    self.scan_dynamic_stmt(a);
                }
            }
            Statement::VariableDeclaration(v) => {
                for d in &v.declarations {
                    if let Some(ref init) = d.init {
                        self.scan_dynamic_expr(init);
                    }
                }
            }
            Statement::FunctionDeclaration(f) => {
                if let Some(ref b) = f.body {
                    for s in &b.statements {
                        self.scan_dynamic_stmt(s);
                    }
                }
            }
            Statement::ExportNamedDeclaration(e) => {
                if let Some(Declaration::VariableDeclaration(v)) = &e.declaration {
                    for d in &v.declarations {
                        if let Some(ref init) = d.init {
                            self.scan_dynamic_expr(init);
                        }
                    }
                } else if let Some(Declaration::FunctionDeclaration(f)) = &e.declaration
                    && let Some(ref b) = f.body
                {
                    for s in &b.statements {
                        self.scan_dynamic_stmt(s);
                    }
                } else if let Some(Declaration::ClassDeclaration(c)) = &e.declaration {
                    self.scan_dynamic_class(c);
                }
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(ref b) = f.body {
                        for s in &b.statements {
                            self.scan_dynamic_stmt(s);
                        }
                    }
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    self.scan_dynamic_class(c);
                }
                other => {
                    if let Some(ex) = other.as_expression() {
                        self.scan_dynamic_expr(ex);
                    }
                }
            },
            Statement::ClassDeclaration(c) => self.scan_dynamic_class(c),
            Statement::ForStatement(f) => {
                if let Some(ForStatementInit::VariableDeclaration(v)) = &f.init {
                    for d in &v.declarations {
                        if let Some(ref init) = d.init {
                            self.scan_dynamic_expr(init);
                        }
                    }
                }
                if let Some(ref t) = f.test {
                    self.scan_dynamic_expr(t);
                }
                if let Some(ref u) = f.update {
                    self.scan_dynamic_expr(u);
                }
                self.scan_dynamic_stmt(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.scan_dynamic_expr(&f.right);
                self.scan_dynamic_stmt(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.scan_dynamic_expr(&f.right);
                self.scan_dynamic_stmt(&f.body);
            }
            Statement::WhileStatement(w) => {
                self.scan_dynamic_expr(&w.test);
                self.scan_dynamic_stmt(&w.body);
            }
            Statement::DoWhileStatement(w) => {
                self.scan_dynamic_stmt(&w.body);
                self.scan_dynamic_expr(&w.test);
            }
            Statement::SwitchStatement(sw) => {
                self.scan_dynamic_expr(&sw.discriminant);
                for c in &sw.cases {
                    if let Some(ref t) = c.test {
                        self.scan_dynamic_expr(t);
                    }
                    for s in &c.consequent {
                        self.scan_dynamic_stmt(s);
                    }
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.scan_dynamic_stmt(s);
                }
                if let Some(ref h) = t.handler {
                    for s in &h.body.body {
                        self.scan_dynamic_stmt(s);
                    }
                }
                if let Some(ref f) = t.finalizer {
                    for s in &f.body {
                        self.scan_dynamic_stmt(s);
                    }
                }
            }
            Statement::ThrowStatement(t) => self.scan_dynamic_expr(&t.argument),
            _ => {}
        }
    }

    fn scan_dynamic_class(&mut self, c: &Class<'_>) {
        for el in &c.body.body {
            match el {
                ClassElement::MethodDefinition(m) => {
                    if let Some(ref b) = m.value.body {
                        for s in &b.statements {
                            self.scan_dynamic_stmt(s);
                        }
                    }
                }
                ClassElement::PropertyDefinition(p) => {
                    if let Some(ref v) = p.value {
                        self.scan_dynamic_expr(v);
                    }
                }
                _ => {}
            }
        }
    }

    fn scan_dynamic_expr(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::ImportExpression(ie) => {
                if let Expression::StringLiteral(sl) = &ie.source {
                    self.record_import_spec(
                        sl.value.as_str(),
                        ie.span.start,
                        Vec::new(),
                        FactKind::Import,
                    );
                } else {
                    self.scan.restricted.push(Restricted {
                        line: self.lines.line_of(ie.span.start),
                        form: "import()".to_string(),
                        detail: "computed target".to_string(),
                    });
                }
                self.scan_dynamic_expr(&ie.source);
            }
            Expression::CallExpression(c) => {
                if self.is_require_call(c) {
                    if let Some(Expression::StringLiteral(sl)) =
                        c.arguments.first().and_then(|a| a.as_expression())
                    {
                        self.record_import_spec(
                            sl.value.as_str(),
                            c.span.start,
                            Vec::new(),
                            FactKind::Import,
                        );
                    } else {
                        self.scan.restricted.push(Restricted {
                            line: self.lines.line_of(c.span.start),
                            form: "require()".to_string(),
                            detail: "computed target".to_string(),
                        });
                    }
                }
                self.scan_dynamic_expr(&c.callee);
                for a in &c.arguments {
                    if let Some(e) = a.as_expression() {
                        self.scan_dynamic_expr(e);
                    }
                }
            }
            Expression::ArrowFunctionExpression(af) => {
                for s in &af.body.statements {
                    self.scan_dynamic_stmt(s);
                }
            }
            Expression::FunctionExpression(f) => {
                if let Some(ref b) = f.body {
                    for s in &b.statements {
                        self.scan_dynamic_stmt(s);
                    }
                }
            }
            Expression::AwaitExpression(a) => self.scan_dynamic_expr(&a.argument),
            Expression::ParenthesizedExpression(p) => self.scan_dynamic_expr(&p.expression),
            Expression::TSAsExpression(a) => self.scan_dynamic_expr(&a.expression),
            Expression::TSTypeAssertion(a) => self.scan_dynamic_expr(&a.expression),
            Expression::TSSatisfiesExpression(s) => self.scan_dynamic_expr(&s.expression),
            Expression::TSNonNullExpression(n) => self.scan_dynamic_expr(&n.expression),
            Expression::ConditionalExpression(c) => {
                self.scan_dynamic_expr(&c.test);
                self.scan_dynamic_expr(&c.consequent);
                self.scan_dynamic_expr(&c.alternate);
            }
            Expression::BinaryExpression(b) => {
                self.scan_dynamic_expr(&b.left);
                self.scan_dynamic_expr(&b.right);
            }
            Expression::LogicalExpression(l) => {
                self.scan_dynamic_expr(&l.left);
                self.scan_dynamic_expr(&l.right);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.scan_dynamic_expr(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => self.scan_dynamic_expr(&p.value),
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.scan_dynamic_expr(&sp.argument)
                        }
                    }
                }
            }
            Expression::AssignmentExpression(a) => self.scan_dynamic_expr(&a.right),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.scan_dynamic_expr(e);
                }
            }
            Expression::StaticMemberExpression(m) => self.scan_dynamic_expr(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.scan_dynamic_expr(&m.object);
                self.scan_dynamic_expr(&m.expression);
            }
            Expression::NewExpression(ne) => {
                self.scan_dynamic_expr(&ne.callee);
                for a in &ne.arguments {
                    if let Some(e) = a.as_expression() {
                        self.scan_dynamic_expr(e);
                    }
                }
            }
            Expression::JSXElement(el) => {
                for attr in &el.opening_element.attributes {
                    if let JSXAttributeItem::Attribute(a) = attr
                        && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
                        && let Some(e) = ec.expression.as_expression()
                    {
                        self.scan_dynamic_expr(e);
                    }
                }
                for child in &el.children {
                    self.scan_dynamic_jsx_child(child);
                }
            }
            Expression::JSXFragment(frag) => {
                for child in &frag.children {
                    self.scan_dynamic_jsx_child(child);
                }
            }
            Expression::ChainExpression(ch) => match &ch.expression {
                ChainElement::CallExpression(c) => {
                    self.scan_dynamic_expr(&c.callee);
                    for a in &c.arguments {
                        if let Some(e) = a.as_expression() {
                            self.scan_dynamic_expr(e);
                        }
                    }
                }
                ChainElement::StaticMemberExpression(m) => self.scan_dynamic_expr(&m.object),
                ChainElement::ComputedMemberExpression(m) => {
                    self.scan_dynamic_expr(&m.object);
                    self.scan_dynamic_expr(&m.expression);
                }
                ChainElement::TSNonNullExpression(n) => self.scan_dynamic_expr(&n.expression),
                _ => {}
            },
            Expression::UnaryExpression(u) => self.scan_dynamic_expr(&u.argument),
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.scan_dynamic_expr(e);
                }
            }
            _ => {}
        }
    }

    fn scan_dynamic_jsx_child(&mut self, child: &JSXChild<'_>) {
        match child {
            JSXChild::ExpressionContainer(ec) => {
                if let Some(e) = ec.expression.as_expression() {
                    self.scan_dynamic_expr(e);
                }
            }
            JSXChild::Element(el) => {
                for attr in &el.opening_element.attributes {
                    if let JSXAttributeItem::Attribute(a) = attr
                        && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
                        && let Some(e) = ec.expression.as_expression()
                    {
                        self.scan_dynamic_expr(e);
                    }
                }
                for c in &el.children {
                    self.scan_dynamic_jsx_child(c);
                }
            }
            JSXChild::Fragment(frag) => {
                for c in &frag.children {
                    self.scan_dynamic_jsx_child(c);
                }
            }
            _ => {}
        }
    }

    fn is_literal_ts_type(&self, ty: &TSType<'_>) -> bool {
        match ty {
            TSType::TSLiteralType(lt) => matches!(
                lt.literal,
                TSLiteral::StringLiteral(_) | TSLiteral::NumericLiteral(_)
            ),
            TSType::TSUnionType(u) => {
                !u.types.is_empty() && u.types.iter().all(|t| self.is_literal_ts_type(t))
            }
            TSType::TSParenthesizedType(p) => self.is_literal_ts_type(&p.type_annotation),
            TSType::TSTypeReference(tr) => matches!(
                &tr.type_name,
                TSTypeName::IdentifierReference(id)
                    if self.literal_type_aliases.contains(id.name.as_str())
            ),
            _ => false,
        }
    }

    fn collect_literal_type_aliases(&mut self, program: &Program<'_>) {
        let mut raw_aliases: Vec<(&str, &TSType<'_>)> = Vec::new();
        for stmt in &program.body {
            let alias = match stmt {
                Statement::TSTypeAliasDeclaration(a) => Some(a.as_ref()),
                Statement::ExportNamedDeclaration(e) => match &e.declaration {
                    Some(Declaration::TSTypeAliasDeclaration(a)) => Some(a.as_ref()),
                    _ => None,
                },
                _ => None,
            };
            if let Some(a) = alias {
                raw_aliases.push((a.id.name.as_str(), &a.type_annotation));
            }
        }
        // Fixed-point loop to handle chained literal type aliases.
        loop {
            let mut added = false;
            for (name, ty) in &raw_aliases {
                if !self.literal_type_aliases.contains(*name) && self.is_literal_ts_type(ty) {
                    self.literal_type_aliases.insert((*name).to_string());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
    }

    fn collect_literal_consts(&mut self, program: &Program<'_>) {
        for stmt in &program.body {
            let decl = match stmt {
                Statement::VariableDeclaration(v) if v.kind == VariableDeclarationKind::Const => {
                    Some(v.as_ref())
                }
                Statement::ExportNamedDeclaration(e) => match &e.declaration {
                    Some(Declaration::VariableDeclaration(v))
                        if v.kind == VariableDeclarationKind::Const =>
                    {
                        Some(v.as_ref())
                    }
                    _ => None,
                },
                _ => None,
            };
            let Some(v) = decl else { continue };
            for d in &v.declarations {
                if let (BindingPattern::BindingIdentifier(id), Some(init)) = (&d.id, &d.init)
                    && is_literal_expr(strip_transparent(init))
                    && let Some(sym) = id.symbol_id.get()
                {
                    self.const_literals.insert(sym);
                }
            }
        }
    }

    fn check_top_statements(&mut self, program: &Program<'_>) {
        for stmt in &program.body {
            let inner_decl = match stmt {
                Statement::ExportNamedDeclaration(e) => e.declaration.as_ref(),
                Statement::ClassDeclaration(_) => None,
                Statement::VariableDeclaration(_) => None,
                _ => None,
            };
            match stmt {
                Statement::ClassDeclaration(c) => self.check_top_class(c),
                Statement::VariableDeclaration(v) => self.check_top_vars(v),
                Statement::ExportNamedDeclaration(_) => match inner_decl {
                    Some(Declaration::ClassDeclaration(c)) => self.check_top_class(c),
                    Some(Declaration::VariableDeclaration(v)) => self.check_top_vars(v),
                    _ => {}
                },
                _ => {}
            }
        }
    }

    fn check_top_class(&mut self, c: &Class<'_>) {
        if self.test {
            return;
        }
        let name = c.id.as_ref().map(|i| i.name.as_str()).unwrap_or("");
        if name.ends_with("Error") {
            return;
        }
        let has_method = c.body.body.iter().any(|el| {
            matches!(
                el,
                ClassElement::MethodDefinition(m)
                    if matches!(
                        m.kind,
                        MethodDefinitionKind::Method
                            | MethodDefinitionKind::Get
                            | MethodDefinitionKind::Set
                    )
            )
        });
        if has_method {
            return;
        }
        let mutable_prop = c
            .body
            .body
            .iter()
            .any(|el| matches!(el, ClassElement::PropertyDefinition(p) if !p.readonly));
        let mutable_ctor = c.body.body.iter().any(|el| match el {
            ClassElement::MethodDefinition(m) if m.kind == MethodDefinitionKind::Constructor => m
                .value
                .params
                .items
                .iter()
                .any(|p| p.accessibility.is_some() && !p.readonly),
            _ => false,
        });
        if mutable_prop || mutable_ctor {
            self.scan.purity.push(PurityItem {
                line: self.lines.line_of(c.span.start),
                code: Code::UnfrozenValue,
                key: name.to_string(),
                message: format!("class `{name}` has mutable fields"),
                hint: "use readonly fields for a value class or an explicit state owner"
                    .to_string(),
            });
        }
    }

    fn check_top_vars(&mut self, v: &VariableDeclaration<'_>) {
        if self.test {
            return;
        }
        for d in &v.declarations {
            let BindingPattern::BindingIdentifier(id) = &d.id else {
                continue;
            };
            let is_const = v.kind == VariableDeclarationKind::Const;
            let mut_init = d
                .init
                .as_ref()
                .is_some_and(|init| self.is_mutable_initializer(init));
            if !is_const || mut_init {
                self.scan.purity.push(PurityItem {
                    line: self.lines.line_of(d.span.start),
                    code: Code::UnfrozenValue,
                    key: id.name.to_string(),
                    message: format!("module binding `{}` owns mutable state", id.name),
                    hint: "use an immutable value or move state into an explicit owner".to_string(),
                });
            }
        }
    }

    fn is_mutable_initializer(&self, orig: &Expression<'_>) -> bool {
        let e = strip_transparent(orig);
        let alloc = if let Expression::CallExpression(c) = e
            && self
                .reference_expr(&c.callee)
                .is_some_and(|r| r.canonical == "Object.freeze")
        {
            match c.arguments.first().and_then(|a| a.as_expression()) {
                Some(inner) => strip_transparent(inner),
                None => e,
            }
        } else {
            e
        };
        if let Expression::NewExpression(ne) = alloc
            && let Some(r) = self.reference_expr(&ne.callee)
        {
            return matches!(r.canonical.as_str(), "Map" | "Set" | "WeakMap" | "WeakSet");
        }
        false
    }

    fn ident_sym(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.scoping.get_reference(ref_id).symbol_id()
    }

    fn reference_expr(&self, expr: &Expression<'_>) -> Option<TsRef> {
        let (root_expr, parts) = access_chain(expr)?;
        let Expression::Identifier(id) = root_expr else {
            return None;
        };
        let sym = self.ident_sym(id);
        if let Some(s) = sym {
            if let Some(b) = self.bindings.get(&s) {
                let mut members = Vec::new();
                if !b.member.is_empty() && b.member != "default" {
                    members.push(b.member.clone());
                }
                members.extend(parts.iter().cloned());
                let canonical =
                    if b.spec == "vitest" || b.spec == "@jest/globals" || b.spec == "react" {
                        members.join(".")
                    } else {
                        let clean_spec = b.spec.strip_prefix("node:").unwrap_or(&b.spec);
                        let mut all = vec![clean_spec.to_string()];
                        all.extend(members);
                        all.join(".")
                    };
                return Some(TsRef {
                    binding: Some(b.clone()),
                    parts,
                    root_text: id.name.to_string(),
                    canonical,
                    global: false,
                    local: false,
                });
            }
            return Some(TsRef {
                binding: None,
                parts,
                root_text: id.name.to_string(),
                canonical: String::new(),
                global: false,
                local: true,
            });
        }
        let mut all = vec![id.name.to_string()];
        all.extend(parts.iter().cloned());
        Some(TsRef {
            binding: None,
            parts,
            root_text: id.name.to_string(),
            canonical: all.join("."),
            global: true,
            local: false,
        })
    }

    fn imported_root(&self, expr: &Expression<'_>) -> bool {
        let mut cur = strip_transparent(expr);
        loop {
            match cur {
                Expression::StaticMemberExpression(m) => cur = strip_transparent(&m.object),
                Expression::ComputedMemberExpression(m) => cur = strip_transparent(&m.object),
                _ => break,
            }
        }
        if let Expression::Identifier(id) = cur
            && let Some(sym) = self.ident_sym(id)
        {
            return self.bindings.contains_key(&sym);
        }
        false
    }

    fn is_inlined_env(&self, expr: &Expression<'_>, is_written: bool) -> bool {
        if is_written {
            return false;
        }
        if !self
            .config
            .inlined_env_roots
            .iter()
            .any(|r| self.path.starts_with(r))
        {
            return false;
        }
        let mut cur = strip_transparent(expr);
        loop {
            let (obj, key_opt) = match cur {
                Expression::StaticMemberExpression(m) => {
                    (&m.object, Some(m.property.name.as_str()))
                }
                Expression::ComputedMemberExpression(m) => {
                    let k = match &m.expression {
                        Expression::StringLiteral(sl) => Some(sl.value.as_str()),
                        _ => None,
                    };
                    (&m.object, k)
                }
                _ => return false,
            };
            let env = strip_transparent(obj);
            if let Expression::StaticMemberExpression(em) = env
                && em.property.name == "env"
                && !em.optional
            {
                let root = strip_transparent(&em.object);
                if let Some(r) = self.reference_expr(root)
                    && r.global
                    && r.canonical == "process"
                {
                    let Some(key) = key_opt else {
                        return false;
                    };
                    let pre = &self.config.inlined_env_prefix;
                    return key.starts_with(pre)
                        && key.len() > pre.len()
                        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
                }
            }
            cur = env;
        }
    }

    fn record_acquisition(
        &mut self,
        offset: u32,
        name: &str,
        ref_opt: Option<&TsRef>,
        called: bool,
        is_written: bool,
        expr: &Expression<'_>,
    ) {
        if self.test {
            return;
        }
        if let Some((kind, target)) = ts_read_kind(name) {
            if target == "process.env" && self.is_inlined_env(expr, is_written) {
                return;
            }
            self.scan.ambient.push(Acquisition {
                line: self.lines.line_of(offset),
                kind: kind.to_string(),
                target: target.to_string(),
            });
            return;
        }
        if ref_opt.is_some_and(|r| r.global)
            && let Some((kind, target)) = browser_read_kind(name)
        {
            self.scan.ambient.push(Acquisition {
                line: self.lines.line_of(offset),
                kind: kind.to_string(),
                target,
            });
            return;
        }
        if called && let Some(kind) = ts_call_kind(name) {
            self.scan.ambient.push(Acquisition {
                line: self.lines.line_of(offset),
                kind: kind.to_string(),
                target: name.to_string(),
            });
        }
    }

    fn check_global_name(&self, expr: &Expression<'_>) -> Option<String> {
        let r = self.reference_expr(expr)?;
        if !r.global {
            return None;
        }
        if r.parts.is_empty() {
            return Some(r.root_text);
        }
        if GLOBAL_OBJECTS.contains(&r.root_text.as_str()) && r.parts.len() == 1 {
            return Some(r.parts[0].clone());
        }
        None
    }

    fn check_assignment_target(&mut self, offset: u32, target: &AssignmentTarget<'_>) {
        match target {
            AssignmentTarget::StaticMemberExpression(m) => {
                let Some((root, mut parts)) = access_chain(&m.object) else {
                    return;
                };
                parts.push(m.property.name.to_string());
                self.check_write_parts(offset, root, &parts, target.span());
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                let key = match &m.expression {
                    Expression::StringLiteral(sl) => Some(sl.value.to_string()),
                    Expression::NumericLiteral(nl) => nl.raw.as_ref().map(|r| r.to_string()),
                    _ => None,
                };
                if let Some((root, mut parts)) = access_chain(&m.object)
                    && let Some(k) = key
                {
                    parts.push(k);
                    self.check_write_parts(offset, root, &parts, target.span());
                }
            }
            _ => {}
        }
    }

    fn check_write_parts(
        &mut self,
        offset: u32,
        root: &Expression<'_>,
        parts: &[String],
        target_span: Span,
    ) {
        if !self.test && parts.len() >= 2 {
            let t = self.text(target_span).to_string();
            self.scan.purity.push(PurityItem {
                line: self.lines.line_of(offset),
                code: Code::NestedAttrWrite,
                message: format!("write reaches through `{t}`"),
                key: t,
                hint: "ask the immediate owner to update its state".to_string(),
            });
        }
        if let Expression::Identifier(id) = root
            && let Some(sym) = self.ident_sym(id)
            && let Some(b) = self.bindings.get(&sym)
        {
            if !parts.is_empty() {
                let mut label_parts = vec![b.target.clone()];
                label_parts.extend(parts.iter().cloned());
                self.scan.patches.push(Patch {
                    line: self.lines.line_of(offset),
                    form: "assignment".to_string(),
                    target: label_parts.join("."),
                    code: if b.first_party {
                        Code::FirstPartyPatch
                    } else {
                        Code::ThirdPartyPatch
                    },
                    imported: false,
                });
            }
            if parts.iter().any(|p| p == "prototype" || p == "__proto__") {
                self.scan.restricted.push(Restricted {
                    line: self.lines.line_of(offset),
                    form: "runtime rewrite of import".to_string(),
                    detail: "prototype".to_string(),
                });
            }
        }
    }

    fn check_write(&mut self, offset: u32, target: &Expression<'_>) {
        if let Some((_, parts)) = access_chain(target)
            && !self.test
            && parts.len() >= 2
        {
            let t = self.text(target.span()).to_string();
            self.scan.purity.push(PurityItem {
                line: self.lines.line_of(offset),
                code: Code::NestedAttrWrite,
                message: format!("write reaches through `{t}`"),
                key: t,
                hint: "ask the immediate owner to update its state".to_string(),
            });
        }
        if let Some(r) = self.reference_expr(target)
            && let Some(b) = r.binding
            && !r.parts.is_empty()
        {
            let mut label_parts = vec![b.target.clone()];
            label_parts.extend(r.parts);
            self.scan.patches.push(Patch {
                line: self.lines.line_of(offset),
                form: "assignment".to_string(),
                target: label_parts.join("."),
                code: if b.first_party {
                    Code::FirstPartyPatch
                } else {
                    Code::ThirdPartyPatch
                },
                imported: false,
            });
        }
        // runtime rewrite of import via prototype / __proto__
        if let Some((_, parts)) = access_chain(target)
            && parts.iter().any(|p| p == "prototype" || p == "__proto__")
            && self.imported_root(target)
        {
            self.scan.restricted.push(Restricted {
                line: self.lines.line_of(offset),
                form: "runtime rewrite of import".to_string(),
                detail: "prototype".to_string(),
            });
        }
    }

    fn check_patch_call(&mut self, call: &CallExpression<'_>, ref_opt: Option<&TsRef>) {
        if !self.test {
            return;
        }
        let Some(r) = ref_opt else { return };
        let form = r.canonical.as_str();
        if !matches!(
            form,
            "vi.mock"
                | "vi.doMock"
                | "vi.spyOn"
                | "vi.stubEnv"
                | "vi.stubGlobal"
                | "vi.replaceProperty"
                | "jest.mock"
                | "jest.doMock"
                | "jest.spyOn"
                | "jest.stubEnv"
                | "jest.stubGlobal"
                | "jest.replaceProperty"
        ) {
            return;
        }
        let line = self.lines.line_of(call.span.start);
        let first = call.arguments.first().and_then(|a| a.as_expression());
        let second = call.arguments.get(1).and_then(|a| a.as_expression());
        if form.ends_with(".mock") || form.ends_with(".doMock") {
            let lit = match first {
                Some(Expression::ImportExpression(ie)) => Some(&ie.source),
                other => other,
            };
            if let Some(Expression::StringLiteral(sl)) = lit {
                let b = self.record_import_spec(
                    sl.value.as_str(),
                    call.span.start,
                    Vec::new(),
                    FactKind::Patch,
                );
                let code = if b.unresolved {
                    Code::UnresolvedPatch
                } else if b.first_party {
                    Code::FirstPartyPatch
                } else {
                    Code::ThirdPartyPatch
                };
                self.scan.patches.push(Patch {
                    line,
                    form: form.to_string(),
                    target: b.target,
                    code,
                    imported: false,
                });
            } else {
                self.scan.patches.push(Patch {
                    line,
                    form: form.to_string(),
                    target: first
                        .map(|f| self.text(f.span()).to_string())
                        .unwrap_or_else(|| "<missing>".to_string()),
                    code: Code::UnresolvedPatch,
                    imported: false,
                });
            }
        } else if form.ends_with(".stubEnv") || form.ends_with(".stubGlobal") {
            let target = match first {
                Some(Expression::StringLiteral(sl)) => sl.value.to_string(),
                Some(f) => self.text(f.span()).to_string(),
                None => "<missing>".to_string(),
            };
            self.scan.patches.push(Patch {
                line,
                form: form.to_string(),
                target,
                code: if form.ends_with(".stubEnv") {
                    Code::EnvPatch
                } else {
                    Code::StdlibPatch
                },
                imported: false,
            });
        } else {
            let target_ref = first.and_then(|f| self.reference_expr(f));
            let member = second.and_then(|s| match s {
                Expression::StringLiteral(sl) => Some(sl.value.as_str()),
                _ => None,
            });
            let known = target_ref.as_ref().is_some_and(|t| !t.local) && member.is_some();
            if known {
                let t = target_ref.as_ref().unwrap();
                let mem = member.unwrap();
                let mut label_parts = vec![
                    t.binding
                        .as_ref()
                        .map(|b| b.target.clone())
                        .unwrap_or_else(|| t.root_text.clone()),
                ];
                label_parts.extend(t.parts.iter().cloned());
                label_parts.push(mem.to_string());
                let label = label_parts.join(".");
                let code = match &t.binding {
                    Some(b) if b.first_party => Code::FirstPartyPatch,
                    Some(_) => Code::ThirdPartyPatch,
                    None => Code::StdlibPatch,
                };
                self.scan.patches.push(Patch {
                    line,
                    form: form.to_string(),
                    target: label.clone(),
                    code,
                    imported: false,
                });
                if !t.parts.is_empty() {
                    self.scan.purity.push(PurityItem {
                        line,
                        code: Code::NestedPatchTarget,
                        message: format!("patch reaches through nested target `{label}`"),
                        key: label,
                        hint: "inject the direct collaborator instead of traversing its internals"
                            .to_string(),
                    });
                }
            } else {
                let label = format!(
                    "{}.{}",
                    first.map(|f| self.text(f.span())).unwrap_or(""),
                    second.map(|s| self.text(s.span())).unwrap_or("")
                );
                self.scan.patches.push(Patch {
                    line,
                    form: form.to_string(),
                    target: label,
                    code: Code::UnresolvedPatch,
                    imported: false,
                });
            }
        }
    }

    fn is_require_call(&self, call: &CallExpression<'_>) -> bool {
        let Expression::Identifier(id) = &call.callee else {
            return false;
        };
        if id.name != "require" {
            return false;
        }
        self.ident_sym(id).is_none()
    }

    #[allow(clippy::too_many_arguments)]
    fn check_function(
        &mut self,
        name: &str,
        params: &FormalParameters<'_>,
        ret: Option<&TSTypeAnnotation<'_>>,
        is_async: bool,
        is_exported: bool,
        body: Option<&FunctionBody<'_>>,
        offset: u32,
    ) {
        self.owner_stack.push(name.to_string());
        let ow = self.owner();
        let line = self.lines.line_of(offset);
        let non_this: Vec<&FormalParameter<'_>> = params
            .items
            .iter()
            .filter(|p| {
                !matches!(&p.pattern, BindingPattern::BindingIdentifier(id) if id.name == "this")
            })
            .collect();
        for p in &non_this {
            if let BindingPattern::BindingIdentifier(id) = &p.pattern
                && let Some(ref ta) = p.type_annotation
                && self.is_literal_ts_type(&ta.type_annotation)
                && let Some(sym) = id.symbol_id.get()
            {
                self.const_literals.insert(sym);
            }
        }
        if !self.test && non_this.len() > self.config.max_params {
            self.scan.purity.push(PurityItem {
                line,
                code: Code::WideParams,
                key: ow.clone(),
                message: format!(
                    "`{ow}` takes {} parameters (max {})",
                    non_this.len(),
                    self.config.max_params
                ),
                hint: "group related parameters into a cohesive value type".to_string(),
            });
        }
        if !self.test {
            let mut has_any = false;
            for p in &non_this {
                if let Some(ref ta) = p.type_annotation
                    && matches!(ta.type_annotation, TSType::TSAnyKeyword(_))
                {
                    has_any = true;
                    let slot = match &p.pattern {
                        BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                        _ => "<pattern>",
                    };
                    self.scan.any_collaborators.push(AnyCollaboratorSite {
                        line: self.lines.line_of(ta.type_annotation.span().start),
                        column: self.lines.col_of(ta.type_annotation.span().start),
                        qualname: ow.clone(),
                        slot: slot.to_string(),
                        role: "parameter".to_string(),
                    });
                }
            }
            if let Some(r) = ret
                && matches!(r.type_annotation, TSType::TSAnyKeyword(_))
            {
                has_any = true;
                self.scan.any_collaborators.push(AnyCollaboratorSite {
                    line: self.lines.line_of(r.type_annotation.span().start),
                    column: self.lines.col_of(r.type_annotation.span().start),
                    qualname: ow.clone(),
                    slot: "return".to_string(),
                    role: "return".to_string(),
                });
            }
            if is_async {
                self.add_effect(offset, "async");
            }
            if is_exported && has_any {
                self.scan.purity.push(PurityItem {
                    line,
                    code: Code::UntypedExport,
                    key: ow.clone(),
                    message: format!("exported function `{ow}` exposes any at its boundary"),
                    hint: "use concrete parameter and return types; compiler-inferred concrete types are accepted".to_string(),
                });
            }
            // pass-through check
            if is_exported
                && !non_this.is_empty()
                && non_this.iter().all(|p| {
                    !p.optional && matches!(p.pattern, BindingPattern::BindingIdentifier(_))
                })
                && let Some(b) = body
                && b.statements.len() == 1
                && let Statement::ReturnStatement(rs) = &b.statements[0]
                && let Some(ref arg_expr) = rs.argument
            {
                let unwrapped = match arg_expr {
                    Expression::AwaitExpression(a) => &a.argument,
                    other => other,
                };
                if let Expression::CallExpression(call) = unwrapped
                    && call.arguments.len() == non_this.len()
                    && call.arguments.iter().zip(non_this.iter()).all(|(a, p)| {
                        let Some(Expression::Identifier(aid)) = a.as_expression() else {
                            return false;
                        };
                        let BindingPattern::BindingIdentifier(pid) = &p.pattern else {
                            return false;
                        };
                        self.ident_sym(aid).is_some() && self.ident_sym(aid) == pid.symbol_id.get()
                    })
                {
                    self.scan.purity.push(PurityItem {
                        line,
                        code: Code::PassThroughFunction,
                        key: ow.clone(),
                        message: format!("`{ow}` only forwards its parameters"),
                        hint:
                            "call the target directly or give the wrapper a domain responsibility"
                                .to_string(),
                    });
                }
            }
        }
        self.owner_stack.pop();
    }

    fn visit_program(&mut self, program: &Program<'_>) {
        for stmt in &program.body {
            self.visit_stmt(stmt);
        }
    }

    fn visit_stmt(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.visit_stmt(s);
                }
            }
            Statement::ExportNamedDeclaration(e) => {
                if let Some(ref d) = e.declaration {
                    self.visit_decl(d, true);
                }
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let n = f.id.as_ref().map(|i| i.name.as_str()).unwrap_or("<lambda>");
                    self.check_function(
                        n,
                        &f.params,
                        f.return_type.as_deref(),
                        f.r#async,
                        true,
                        f.body.as_deref(),
                        f.span.start,
                    );
                    self.owner_stack.push(n.to_string());
                    if let Some(ref b) = f.body {
                        for s in &b.statements {
                            self.visit_stmt(s);
                        }
                    }
                    self.owner_stack.pop();
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    self.visit_class(c);
                }
                other => {
                    if let Some(expr) = other.as_expression() {
                        self.visit_expr(expr, false, false);
                    }
                }
            },
            Statement::FunctionDeclaration(f) => self.visit_func_decl(f, false),
            Statement::ClassDeclaration(c) => self.visit_class(c),
            Statement::VariableDeclaration(v) => self.visit_var_decl(v, false),
            Statement::TSModuleDeclaration(m) => {
                if !self.path.ends_with(".d.ts")
                    && !self.path.ends_with(".d.mts")
                    && !self.path.ends_with(".d.cts")
                {
                    if m.declare
                        && matches!(m.id, TSModuleDeclarationName::Identifier(ref id) if id.name == "global")
                    {
                        self.scan.restricted.push(Restricted {
                            line: self.lines.line_of(m.span.start),
                            form: "declare global".to_string(),
                            detail: String::new(),
                        });
                    } else if let TSModuleDeclarationName::StringLiteral(ref sl) = m.id {
                        self.scan.restricted.push(Restricted {
                            line: self.lines.line_of(m.span.start),
                            form: "declare module".to_string(),
                            detail: sl.value.to_string(),
                        });
                    }
                }
                if let Some(TSModuleDeclarationBody::TSModuleBlock(b)) = &m.body {
                    for s in &b.body {
                        self.visit_stmt(s);
                    }
                }
            }
            Statement::ExpressionStatement(e) => self.visit_expr(&e.expression, false, false),
            Statement::ReturnStatement(r) => {
                if let Some(ref arg) = r.argument {
                    self.visit_expr(arg, false, false);
                }
            }
            Statement::IfStatement(i) => {
                if !self.test {
                    self.check_enum_subset_expr(&i.test, i.span.start);
                }
                self.visit_expr(&i.test, false, false);
                self.visit_stmt(&i.consequent);
                if let Some(ref alt) = i.alternate {
                    self.visit_stmt(alt);
                }
            }
            Statement::ForStatement(f) => {
                if let Some(init) = &f.init {
                    match init {
                        ForStatementInit::VariableDeclaration(v) => self.visit_var_decl(v, false),
                        _ => {
                            if let Some(e) = init.as_expression() {
                                self.visit_expr(e, false, false);
                            }
                        }
                    }
                }
                if let Some(ref t) = f.test {
                    self.visit_expr(t, false, false);
                }
                if let Some(ref u) = f.update {
                    self.visit_expr(u, false, false);
                }
                self.visit_stmt(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.visit_expr(&f.right, false, false);
                self.visit_stmt(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.visit_expr(&f.right, false, false);
                self.visit_stmt(&f.body);
            }
            Statement::WhileStatement(w) => {
                self.visit_expr(&w.test, false, false);
                self.visit_stmt(&w.body);
            }
            Statement::DoWhileStatement(w) => {
                self.visit_stmt(&w.body);
                self.visit_expr(&w.test, false, false);
            }
            Statement::SwitchStatement(sw) => {
                self.visit_expr(&sw.discriminant, false, false);
                for c in &sw.cases {
                    if let Some(ref t) = c.test {
                        self.visit_expr(t, false, false);
                    }
                    for s in &c.consequent {
                        self.visit_stmt(s);
                    }
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.visit_stmt(s);
                }
                if let Some(ref h) = t.handler {
                    for s in &h.body.body {
                        self.visit_stmt(s);
                    }
                }
                if let Some(ref f) = t.finalizer {
                    for s in &f.body {
                        self.visit_stmt(s);
                    }
                }
            }
            Statement::ThrowStatement(t) => self.visit_expr(&t.argument, false, false),
            Statement::TSInterfaceDeclaration(i) if !self.test => {
                self.owner_stack.push(i.id.name.to_string());
                for sig in &i.body.body {
                    if let TSSignature::TSPropertySignature(ps) = sig
                        && let Some(ref ta) = ps.type_annotation
                        && matches!(ta.type_annotation, TSType::TSAnyKeyword(_))
                    {
                        self.scan.any_collaborators.push(AnyCollaboratorSite {
                            line: self.lines.line_of(ta.type_annotation.span().start),
                            column: self.lines.col_of(ta.type_annotation.span().start),
                            qualname: self.owner(),
                            slot: ps.key.name().map(|s| s.to_string()).unwrap_or_default(),
                            role: "class-field".to_string(),
                        });
                    }
                }
                self.owner_stack.pop();
            }
            _ => {}
        }
    }

    fn visit_decl(&mut self, decl: &Declaration<'_>, is_exported: bool) {
        match decl {
            Declaration::FunctionDeclaration(f) => self.visit_func_decl(f, is_exported),
            Declaration::ClassDeclaration(c) => self.visit_class(c),
            Declaration::VariableDeclaration(v) => self.visit_var_decl(v, is_exported),
            Declaration::TSInterfaceDeclaration(i) if !self.test => {
                self.owner_stack.push(i.id.name.to_string());
                for sig in &i.body.body {
                    if let TSSignature::TSPropertySignature(ps) = sig
                        && let Some(ref ta) = ps.type_annotation
                        && matches!(ta.type_annotation, TSType::TSAnyKeyword(_))
                    {
                        self.scan.any_collaborators.push(AnyCollaboratorSite {
                            line: self.lines.line_of(ta.type_annotation.span().start),
                            column: self.lines.col_of(ta.type_annotation.span().start),
                            qualname: self.owner(),
                            slot: ps.key.name().map(|s| s.to_string()).unwrap_or_default(),
                            role: "class-field".to_string(),
                        });
                    }
                }
                self.owner_stack.pop();
            }
            _ => {}
        }
    }

    fn visit_func_decl(&mut self, f: &Function<'_>, is_exported: bool) {
        let name = f.id.as_ref().map(|i| i.name.as_str()).unwrap_or("<lambda>");
        self.check_function(
            name,
            &f.params,
            f.return_type.as_deref(),
            f.r#async,
            is_exported,
            f.body.as_deref(),
            f.span.start,
        );
        self.owner_stack.push(name.to_string());
        for p in &f.params.items {
            if let Some(ref init) = p.initializer {
                self.visit_expr(init, false, false);
            }
        }
        if let Some(ref b) = f.body {
            for s in &b.statements {
                self.visit_stmt(s);
            }
        }
        self.owner_stack.pop();
    }

    fn visit_class(&mut self, c: &Class<'_>) {
        let name = c.id.as_ref().map(|i| i.name.as_str()).unwrap_or("<class>");
        self.owner_stack.push(name.to_string());
        for el in &c.body.body {
            match el {
                ClassElement::MethodDefinition(m) => {
                    let mname = if m.kind == MethodDefinitionKind::Constructor {
                        "constructor".to_string()
                    } else {
                        m.key
                            .static_name()
                            .map(|s| s.into_owned())
                            .unwrap_or_else(|| "<lambda>".to_string())
                    };
                    self.check_function(
                        &mname,
                        &m.value.params,
                        m.value.return_type.as_deref(),
                        m.value.r#async,
                        false,
                        m.value.body.as_deref(),
                        m.span.start,
                    );
                    self.owner_stack.push(mname);
                    if let Some(ref b) = m.value.body {
                        for s in &b.statements {
                            self.visit_stmt(s);
                        }
                    }
                    self.owner_stack.pop();
                }
                ClassElement::PropertyDefinition(p) => {
                    if !self.test
                        && let Some(ref ta) = p.type_annotation
                        && matches!(ta.type_annotation, TSType::TSAnyKeyword(_))
                    {
                        self.scan.any_collaborators.push(AnyCollaboratorSite {
                            line: self.lines.line_of(ta.type_annotation.span().start),
                            column: self.lines.col_of(ta.type_annotation.span().start),
                            qualname: self.owner(),
                            slot: p.key.static_name().unwrap_or_default().to_string(),
                            role: "class-field".to_string(),
                        });
                    }
                    if let Some(ref v) = p.value {
                        let pname = p.key.static_name().unwrap_or_default().to_string();
                        self.owner_stack.push(pname);
                        self.visit_expr(v, false, false);
                        self.owner_stack.pop();
                    }
                }
                _ => {}
            }
        }
        self.owner_stack.pop();
    }

    fn try_bind_dynamic_import_decl(
        &mut self,
        pat: &BindingPattern<'_>,
        init: &Expression<'_>,
    ) -> bool {
        let (spec, offset) = match init {
            Expression::AwaitExpression(a) => match strip_transparent(&a.argument) {
                Expression::ImportExpression(ie) => match &ie.source {
                    Expression::StringLiteral(sl) => (sl.value.as_str(), ie.span.start),
                    _ => return false,
                },
                _ => return false,
            },
            Expression::CallExpression(c) if self.is_require_call(c) => {
                match c.arguments.first().and_then(|a| a.as_expression()) {
                    Some(Expression::StringLiteral(sl)) => (sl.value.as_str(), c.span.start),
                    _ => return false,
                }
            }
            _ => return false,
        };
        let mut names = Vec::new();
        if let BindingPattern::ObjectPattern(obj) = pat {
            for prop in &obj.properties {
                if let Some(name) = prop.key.static_name() {
                    names.push(name.into_owned());
                }
            }
        }
        let origin = self.record_import_spec(spec, offset, names, FactKind::Import);
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                self.bind_ident(id, &origin, "");
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if let BindingPattern::BindingIdentifier(id) = &prop.value
                        && let Some(member) = prop.key.static_name()
                    {
                        self.bind_ident(id, &origin, member.as_ref());
                    }
                }
                if let Some(ref rest) = obj.rest
                    && let BindingPattern::BindingIdentifier(id) = &rest.argument
                {
                    self.bind_ident(id, &origin, "");
                }
            }
            _ => {}
        }
        true
    }

    fn visit_var_decl(&mut self, v: &VariableDeclaration<'_>, is_exported: bool) {
        for d in &v.declarations {
            if let BindingPattern::BindingIdentifier(id) = &d.id
                && let Some(sym) = id.symbol_id.get()
            {
                let lit_typed = d
                    .type_annotation
                    .as_ref()
                    .is_some_and(|ta| self.is_literal_ts_type(&ta.type_annotation));
                let const_lit_init = v.kind == VariableDeclarationKind::Const
                    && d.init
                        .as_ref()
                        .is_some_and(|init| is_literal_expr(strip_transparent(init)));
                if lit_typed || const_lit_init {
                    self.const_literals.insert(sym);
                }
            }
            let var_name = match &d.id {
                BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                _ => "",
            };
            if let Some(ref init) = d.init {
                let unwrapped = strip_transparent(init);
                if self.try_bind_dynamic_import_decl(&d.id, unwrapped) {
                    continue;
                }
                if matches!(
                    unwrapped,
                    Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
                ) {
                    let ow_name = if var_name.is_empty() {
                        "<lambda>"
                    } else {
                        var_name
                    };
                    self.visit_expr_fn(init, ow_name, is_exported);
                    continue;
                }
                self.visit_expr(init, false, false);
            }
        }
    }

    fn visit_expr_fn(&mut self, expr: &Expression<'_>, name: &str, is_exported: bool) {
        match strip_transparent(expr) {
            Expression::ArrowFunctionExpression(af) => {
                let body = if af.expression { None } else { Some(&af.body) };
                self.check_function(
                    name,
                    &af.params,
                    af.return_type.as_deref(),
                    af.r#async,
                    is_exported,
                    body.map(|b| b.as_ref()),
                    af.span.start,
                );
                self.owner_stack.push(name.to_string());
                for s in &af.body.statements {
                    self.visit_stmt(s);
                }
                self.owner_stack.pop();
            }
            Expression::FunctionExpression(f) => {
                self.check_function(
                    name,
                    &f.params,
                    f.return_type.as_deref(),
                    f.r#async,
                    is_exported,
                    f.body.as_deref(),
                    f.span.start,
                );
                self.owner_stack.push(name.to_string());
                if let Some(ref b) = f.body {
                    for s in &b.statements {
                        self.visit_stmt(s);
                    }
                }
                self.owner_stack.pop();
            }
            other => self.visit_expr(other, false, false),
        }
    }

    fn visit_expr(&mut self, expr: &Expression<'_>, in_access: bool, is_written: bool) {
        match expr {
            Expression::Identifier(id) => {
                let line = self.lines.line_of(id.span.start);
                if id.name == "eval"
                    && !in_access
                    && self.check_global_name(expr).as_deref() == Some("eval")
                {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "eval of source text".to_string(),
                        detail: String::new(),
                    });
                }
                if let Some(r) = self.reference_expr(expr)
                    && (r.binding.as_ref().is_some_and(|b| b.first_party)
                        || (r.global && !in_access))
                {
                    self.record_acquisition(
                        id.span.start,
                        &r.canonical,
                        Some(&r),
                        false,
                        is_written,
                        expr,
                    );
                }
            }
            Expression::StaticMemberExpression(m) => {
                let line = self.lines.line_of(m.span.start);
                if m.property.name == "eval"
                    && self.check_global_name(expr).as_deref() == Some("eval")
                {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "eval of source text".to_string(),
                        detail: String::new(),
                    });
                }
                if !in_access {
                    self.inspect_outer_access(expr, is_written);
                }
                self.visit_expr(&m.object, true, is_written);
            }
            Expression::ComputedMemberExpression(m) => {
                let line = self.lines.line_of(m.span.start);
                // dynamic global key check
                let base = strip_transparent(&m.object);
                if let Expression::Identifier(id) = base
                    && GLOBAL_OBJECTS.contains(&id.name.as_str())
                    && self.reference_expr(base).is_some_and(|r| r.global)
                    && !self.is_stated_key(&m.expression)
                {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "dynamic global key".to_string(),
                        detail: self.text(m.expression.span()).to_string(),
                    });
                }
                if !in_access {
                    self.inspect_outer_access(expr, is_written);
                }
                self.visit_expr(&m.object, true, is_written);
                self.visit_expr(&m.expression, false, false);
            }
            Expression::CallExpression(c) => {
                let line = self.lines.line_of(c.span.start);
                let ref_opt = self.reference_expr(&c.callee);
                // Function constructor or direct eval() call
                if self.check_global_name(&c.callee).as_deref() == Some("Function") {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "Function constructor".to_string(),
                        detail: String::new(),
                    });
                } else if matches!(strip_transparent(&c.callee), Expression::Identifier(_))
                    && self.check_global_name(&c.callee).as_deref() == Some("eval")
                {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "eval of source text".to_string(),
                        detail: String::new(),
                    });
                }
                // Rewriting calls on import
                if let Some(ref r) = ref_opt
                    && r.global
                    && REWRITING_CALLS.contains(&r.canonical.as_str())
                    && let Some(first) = c.arguments.first().and_then(|a| a.as_expression())
                    && self.imported_root(first)
                {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "runtime rewrite of import".to_string(),
                        detail: r.canonical.clone(),
                    });
                }
                // computed require()
                if self.is_require_call(c) {
                    if let Some(Expression::StringLiteral(sl)) =
                        c.arguments.first().and_then(|a| a.as_expression())
                    {
                        self.record_import_spec(
                            sl.value.as_str(),
                            c.span.start,
                            Vec::new(),
                            FactKind::Import,
                        );
                    } else {
                        self.scan.restricted.push(Restricted {
                            line,
                            form: "require()".to_string(),
                            detail: "computed target".to_string(),
                        });
                    }
                }
                self.check_patch_call(c, ref_opt.as_ref());
                if let Some(ref r) = ref_opt
                    && !r.local
                    && !r.canonical.is_empty()
                {
                    let head = r.canonical.split('.').next().unwrap_or(&r.canonical);
                    let hook_name = if let Some(ref b) = r.binding {
                        r.parts
                            .last()
                            .map(|s| s.as_str())
                            .unwrap_or(b.member.as_str())
                    } else {
                        r.canonical.as_str()
                    };
                    if self.config.impure_calls.contains(&r.canonical)
                        || self.config.impure_calls.contains(head)
                        || self.config.impure_hooks.contains(hook_name)
                    {
                        self.add_effect(c.span.start, &r.canonical);
                    }
                    self.record_acquisition(
                        c.callee.span().start,
                        &r.canonical,
                        Some(r),
                        true,
                        false,
                        &c.callee,
                    );
                }
                // array.includes enum subset check
                if !self.test
                    && let Expression::StaticMemberExpression(m) = &c.callee
                    && m.property.name == "includes"
                    && let Expression::ArrayExpression(arr) = &m.object
                {
                    let vals: Vec<&Expression<'_>> = arr
                        .elements
                        .iter()
                        .filter_map(|el| el.as_expression())
                        .collect();
                    self.check_enum_values(&vals, c.span.start);
                }
                self.inspect_callee_access(&c.callee, true);
                self.visit_expr(&c.callee, true, false);
                for a in &c.arguments {
                    if let Some(e) = a.as_expression() {
                        self.visit_expr(e, false, false);
                    }
                }
            }
            Expression::NewExpression(ne) => {
                let line = self.lines.line_of(ne.span.start);
                if self.check_global_name(&ne.callee).as_deref() == Some("Function") {
                    self.scan.restricted.push(Restricted {
                        line,
                        form: "Function constructor".to_string(),
                        detail: String::new(),
                    });
                }
                let ref_opt = self.reference_expr(&ne.callee);
                if let Some(ref r) = ref_opt
                    && !r.local
                    && !r.canonical.is_empty()
                {
                    let no_args = ne.arguments.is_empty();
                    let head = r.canonical.split('.').next().unwrap_or(&r.canonical);
                    if (r.canonical == "Date" && no_args)
                        || self.config.impure_calls.contains(&r.canonical)
                        || self.config.impure_calls.contains(head)
                    {
                        let label = if r.canonical == "Date" && no_args {
                            "new Date()".to_string()
                        } else {
                            r.canonical.clone()
                        };
                        self.add_effect(ne.span.start, &label);
                    }
                    if r.canonical != "Date" || no_args {
                        self.record_acquisition(
                            ne.callee.span().start,
                            &r.canonical,
                            Some(r),
                            true,
                            false,
                            &ne.callee,
                        );
                    }
                }
                self.inspect_callee_access(&ne.callee, false);
                self.visit_expr(&ne.callee, true, false);
                for a in &ne.arguments {
                    if let Some(e) = a.as_expression() {
                        self.visit_expr(e, false, false);
                    }
                }
            }
            Expression::ImportExpression(ie) => {
                if let Expression::StringLiteral(sl) = &ie.source {
                    self.record_import_spec(
                        sl.value.as_str(),
                        ie.span.start,
                        Vec::new(),
                        FactKind::Import,
                    );
                } else {
                    self.scan.restricted.push(Restricted {
                        line: self.lines.line_of(ie.span.start),
                        form: "import()".to_string(),
                        detail: "computed target".to_string(),
                    });
                }
                self.visit_expr(&ie.source, false, false);
            }
            Expression::TSAsExpression(a) => {
                if !self.test {
                    let is_const = matches!(
                        &a.type_annotation,
                        TSType::TSTypeReference(tr)
                            if matches!(&tr.type_name, TSTypeName::IdentifierReference(id) if id.name == "const")
                    );
                    if !is_const {
                        self.scan.type_casts.push(TypeCastSite {
                            line: self.lines.line_of(a.span.start),
                            column: self.lines.col_of(a.span.start),
                            qualname: self.owner(),
                        });
                    }
                }
                self.visit_expr(&a.expression, in_access, is_written);
            }
            Expression::TSTypeAssertion(a) => {
                if !self.test {
                    self.scan.type_casts.push(TypeCastSite {
                        line: self.lines.line_of(a.span.start),
                        column: self.lines.col_of(a.span.start),
                        qualname: self.owner(),
                    });
                }
                self.visit_expr(&a.expression, in_access, is_written);
            }
            Expression::TSNonNullExpression(n) => {
                self.visit_expr(&n.expression, in_access, is_written);
            }
            Expression::TSSatisfiesExpression(s) => {
                self.visit_expr(&s.expression, in_access, is_written);
            }
            Expression::ParenthesizedExpression(p) => {
                self.visit_expr(&p.expression, in_access, is_written);
            }
            Expression::AssignmentExpression(a) => {
                self.check_assignment_target(a.span.start, &a.left);
                self.visit_expr(&a.right, false, false);
            }
            Expression::UpdateExpression(u) => {
                if let SimpleAssignmentTarget::StaticMemberExpression(m) = &u.argument {
                    let _ = m;
                    let t = self.text(u.argument.span()).to_string();
                    if !self.test && t.matches('.').count() >= 2 {
                        self.scan.purity.push(PurityItem {
                            line: self.lines.line_of(u.span.start),
                            code: Code::NestedAttrWrite,
                            message: format!("write reaches through `{t}`"),
                            key: t,
                            hint: "ask the immediate owner to update its state".to_string(),
                        });
                    }
                }
            }
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::Typeof {
                    return;
                }
                if u.operator == UnaryOperator::Delete {
                    self.check_write(u.span.start, &u.argument);
                    self.visit_expr(&u.argument, false, true);
                } else {
                    self.visit_expr(&u.argument, false, false);
                }
            }
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
                self.visit_expr_fn(expr, "<lambda>", false);
            }
            Expression::BinaryExpression(b) => {
                self.visit_expr(&b.left, false, false);
                self.visit_expr(&b.right, false, false);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expr(&l.left, false, false);
                self.visit_expr(&l.right, false, false);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expr(&c.test, false, false);
                self.visit_expr(&c.consequent, false, false);
                self.visit_expr(&c.alternate, false, false);
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    if let Some(e) = el.as_expression() {
                        self.visit_expr(e, false, false);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let pname = p.key.static_name().map(|s| s.to_string());
                            if let Some(ref pn) = pname {
                                self.owner_stack.push(pn.clone());
                            }
                            self.visit_expr(&p.value, false, false);
                            if pname.is_some() {
                                self.owner_stack.pop();
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            self.visit_expr(&sp.argument, false, false);
                        }
                    }
                }
            }
            Expression::TemplateLiteral(t) => {
                for e in &t.expressions {
                    self.visit_expr(e, false, false);
                }
            }
            Expression::AwaitExpression(a) => self.visit_expr(&a.argument, false, false),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expr(e, false, false);
                }
            }
            Expression::ChainExpression(ch) => match &ch.expression {
                ChainElement::CallExpression(c) => {
                    self.inspect_callee_access(&c.callee, true);
                    self.visit_expr(&c.callee, true, false);
                    for a in &c.arguments {
                        if let Some(e) = a.as_expression() {
                            self.visit_expr(e, false, false);
                        }
                    }
                }
                ChainElement::TSNonNullExpression(n) => {
                    self.visit_expr(&n.expression, in_access, is_written);
                }
                ChainElement::ComputedMemberExpression(m) => {
                    if !in_access {
                        self.inspect_outer_access(expr, is_written);
                    }
                    self.visit_expr(&m.object, true, is_written);
                    self.visit_expr(&m.expression, false, false);
                }
                ChainElement::StaticMemberExpression(m) => {
                    if !in_access {
                        self.inspect_outer_access(expr, is_written);
                    }
                    self.visit_expr(&m.object, true, is_written);
                }
                _ => {}
            },
            Expression::JSXElement(el) => {
                for attr in &el.opening_element.attributes {
                    if let JSXAttributeItem::Attribute(a) = attr
                        && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
                        && let Some(e) = ec.expression.as_expression()
                    {
                        self.visit_expr(e, false, false);
                    }
                }
                for child in &el.children {
                    if let JSXChild::ExpressionContainer(ec) = child
                        && let Some(e) = ec.expression.as_expression()
                    {
                        self.visit_expr(e, false, false);
                    } else if let JSXChild::Element(sub) = child {
                        self.visit_jsx_element(sub);
                    } else if let JSXChild::Fragment(frag) = child {
                        for c in &frag.children {
                            self.visit_jsx_child(c);
                        }
                    }
                }
            }
            Expression::JSXFragment(frag) => {
                for c in &frag.children {
                    self.visit_jsx_child(c);
                }
            }
            _ => {}
        }
    }

    fn visit_jsx_child(&mut self, child: &JSXChild<'_>) {
        match child {
            JSXChild::ExpressionContainer(ec) => {
                if let Some(e) = ec.expression.as_expression() {
                    self.visit_expr(e, false, false);
                }
            }
            JSXChild::Element(el) => self.visit_jsx_element(el),
            JSXChild::Fragment(frag) => {
                for c in &frag.children {
                    self.visit_jsx_child(c);
                }
            }
            _ => {}
        }
    }

    fn visit_jsx_element(&mut self, el: &JSXElement<'_>) {
        for attr in &el.opening_element.attributes {
            if let JSXAttributeItem::Attribute(a) = attr
                && let Some(JSXAttributeValue::ExpressionContainer(ec)) = &a.value
                && let Some(e) = ec.expression.as_expression()
            {
                self.visit_expr(e, false, false);
            }
        }
        for c in &el.children {
            self.visit_jsx_child(c);
        }
    }

    fn inspect_callee_access(&mut self, expr: &Expression<'_>, is_call: bool) {
        let inner = strip_transparent(expr);
        if member_expression(inner).is_some() {
            self.inspect_outer_access_inner(inner, false, is_call);
        }
    }

    fn inspect_outer_access(&mut self, expr: &Expression<'_>, is_written: bool) {
        self.inspect_outer_access_inner(expr, is_written, false);
    }

    fn inspect_outer_access_inner(
        &mut self,
        expr: &Expression<'_>,
        is_written: bool,
        is_call_callee: bool,
    ) {
        let line = self.lines.line_of(expr.span().start);
        let ref_opt = self.reference_expr(expr);
        if let Some(ref r) = ref_opt {
            if let Some(ref b) = r.binding
                && b.first_party
                && b.member.is_empty()
                && !r.parts.is_empty()
                && b.target != self.path
            {
                self.scan.facts.push(Fact {
                    src: self.path.to_string(),
                    dst: b.target.clone(),
                    line,
                    kind: FactKind::Attribute,
                    names: vec![r.parts[0].clone()],
                    detail: self.text(expr.span()).to_string(),
                });
            }
            if !r.canonical.is_empty() {
                self.record_acquisition(
                    expr.span().start,
                    &r.canonical,
                    Some(r),
                    false,
                    is_written,
                    expr,
                );
                if !is_call_callee && r.global && self.config.impure_calls.contains(&r.root_text) {
                    self.add_effect(expr.span().start, &r.root_text);
                }
            }
        } else if let Some(prefix_ref) = self.readable_prefix(expr) {
            self.record_acquisition(
                expr.span().start,
                &prefix_ref.canonical,
                Some(&prefix_ref),
                false,
                is_written,
                expr,
            );
        }
        if !self.test
            && let Some((_, parts)) = access_chain(expr)
        {
            let is_ns = ref_opt
                .as_ref()
                .and_then(|r| r.binding.as_ref())
                .is_some_and(|b| b.member.is_empty());
            let hops = parts.len().saturating_sub(usize::from(is_ns));
            if hops > self.config.max_attr_hops {
                let t = self.text(expr.span()).to_string();
                self.scan.purity.push(PurityItem {
                    line,
                    code: Code::DeepAttrChain,
                    message: format!(
                        "attribute chain has {hops} non-module hops (max {})",
                        self.config.max_attr_hops
                    ),
                    key: t,
                    hint: "pass the needed value or ask the immediate collaborator".to_string(),
                });
            }
        }
    }

    fn readable_prefix(&self, expr: &Expression<'_>) -> Option<TsRef> {
        let mut cur = strip_transparent(expr);
        loop {
            if let Some(r) = self.reference_expr(cur)
                && !r.canonical.is_empty()
            {
                return Some(r);
            }
            cur = match cur {
                Expression::StaticMemberExpression(m) => strip_transparent(&m.object),
                Expression::ComputedMemberExpression(m) => strip_transparent(&m.object),
                _ => return None,
            };
        }
    }

    fn is_stated_key(&self, expr: &Expression<'_>) -> bool {
        let mut cur = expr;
        loop {
            match cur {
                Expression::ParenthesizedExpression(p) => cur = &p.expression,
                Expression::TSNonNullExpression(n) => cur = &n.expression,
                Expression::TSAsExpression(a) => {
                    if self.is_literal_ts_type(&a.type_annotation) {
                        return true;
                    }
                    cur = &a.expression;
                }
                Expression::TSTypeAssertion(a) => {
                    if self.is_literal_ts_type(&a.type_annotation) {
                        return true;
                    }
                    cur = &a.expression;
                }
                Expression::TSSatisfiesExpression(s) => {
                    if self.is_literal_ts_type(&s.type_annotation) {
                        return true;
                    }
                    cur = &s.expression;
                }
                _ => break,
            }
        }
        if is_literal_expr(cur) {
            return true;
        }
        if let Expression::Identifier(id) = cur
            && let Some(sym) = self.ident_sym(id)
        {
            return self.const_literals.contains(&sym);
        }
        false
    }

    fn check_enum_subset_expr(&mut self, expr: &Expression<'_>, offset: u32) {
        let mut vals = Vec::new();
        fn collect<'e>(e: &'e Expression<'e>, out: &mut Vec<&'e Expression<'e>>) {
            let e = strip_transparent(e);
            if let Expression::LogicalExpression(l) = e
                && l.operator == LogicalOperator::Or
            {
                collect(&l.left, out);
                collect(&l.right, out);
            } else if let Expression::BinaryExpression(b) = e
                && matches!(
                    b.operator,
                    BinaryOperator::StrictEquality | BinaryOperator::Equality
                )
            {
                out.push(&b.right);
            }
        }
        collect(expr, &mut vals);
        self.check_enum_values(&vals, offset);
    }

    fn check_enum_values(&mut self, vals: &[&Expression<'_>], offset: u32) {
        let mut groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for v in vals {
            if let Expression::StaticMemberExpression(m) = v
                && let Some(r) = self.reference_expr(&m.object)
                && let Some(b) = r.binding
                && b.first_party
                && b.target != self.path
                && self
                    .enum_defs
                    .get(&b.target)
                    .is_some_and(|set| set.contains(&b.member))
            {
                let identity = format!("{}.{}", b.target, b.member);
                groups
                    .entry(identity)
                    .or_default()
                    .insert(m.property.name.to_string());
            }
        }
        for (identity, members) in groups {
            if members.len() > 1 {
                self.scan.enum_subsets.push(EnumSubsetUse {
                    line: self.lines.line_of(offset),
                    cls_name: identity,
                    members: members.into_iter().collect(),
                });
            }
        }
    }
}

fn strip_transparent<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::TSAsExpression(a) => expr = &a.expression,
            Expression::TSTypeAssertion(a) => expr = &a.expression,
            Expression::TSSatisfiesExpression(s) => expr = &s.expression,
            Expression::TSNonNullExpression(n) => expr = &n.expression,
            _ => return expr,
        }
    }
}

fn member_expression<'a>(expr: &'a Expression<'a>) -> Option<&'a MemberExpression<'a>> {
    match expr {
        Expression::ChainExpression(chain) => chain.expression.as_member_expression(),
        _ => expr.as_member_expression(),
    }
}

fn access_chain<'a>(mut expr: &'a Expression<'a>) -> Option<(&'a Expression<'a>, Vec<String>)> {
    let mut parts = Vec::new();
    loop {
        expr = strip_transparent(expr);
        match member_expression(expr) {
            Some(MemberExpression::StaticMemberExpression(member)) => {
                parts.push(member.property.name.to_string());
                expr = &member.object;
            }
            Some(MemberExpression::ComputedMemberExpression(member)) => {
                let name = match &member.expression {
                    Expression::StringLiteral(literal) => literal.value.to_string(),
                    Expression::NumericLiteral(literal) => literal.raw.as_ref()?.to_string(),
                    _ => return None,
                };
                parts.push(name);
                expr = &member.object;
            }
            _ => break,
        }
    }
    parts.reverse();
    Some((expr, parts))
}

fn is_fn_expr(expr: &Expression<'_>) -> bool {
    matches!(
        expr,
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
    )
}

fn is_literal_expr(expr: &Expression<'_>) -> bool {
    matches!(
        expr,
        Expression::StringLiteral(_) | Expression::NumericLiteral(_)
    )
}
