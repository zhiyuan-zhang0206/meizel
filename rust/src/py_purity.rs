use std::collections::BTreeSet;

use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::parse_expression;
use ruff_source_file::LineIndex;
use ruff_text_size::{Ranged, TextRange};
use rustc_hash::FxHashSet;

use crate::model::{Code, EnumSubsetUse, PurityItem};
use crate::policy::Policy;
use crate::py_resolve::{ModuleContext, dotted_chain};
use crate::tables::tables;

const OS_ENVIRON: &str = "os.environ";
const PATH_IO_METHODS: &[&str] = &[
    "read_text",
    "read_bytes",
    "write_text",
    "write_bytes",
    "mkdir",
    "unlink",
    "rmdir",
    "rename",
    "exists",
    "is_file",
    "is_dir",
    "stat",
    "lstat",
    "open",
    "glob",
    "resolve",
    "iterdir",
    "rglob",
    "is_symlink",
    "readlink",
    "touch",
    "chmod",
    "lchmod",
    "samefile",
    "symlink_to",
    "hardlink_to",
];
const PATH_AMBIGUOUS_METHODS: &[&str] = &["replace"];
const PATH_CLASSES: &[&str] = &["pathlib.Path", "pathlib.PosixPath", "pathlib.PurePath"];
const PATH_DERIVED: &[&str] = &[
    "resolve",
    "with_name",
    "with_suffix",
    "with_stem",
    "expanduser",
    "absolute",
    "joinpath",
    "relative_to",
];
const PATH_ITERATORS: &[&str] = &["iterdir", "glob", "rglob"];
const PATH_WRAPPERS: &[&str] = &[
    "sorted",
    "list",
    "tuple",
    "set",
    "frozenset",
    "reversed",
    "iter",
];
const PATH_TYPES: &[&str] = &["Path", "PurePath", "PosixPath", "WindowsPath"];
const DATA_BASES: &[&str] = &[
    "Enum",
    "StrEnum",
    "IntEnum",
    "Flag",
    "IntFlag",
    "Protocol",
    "TypedDict",
    "NamedTuple",
    "BaseModel",
    "Exception",
    "RuntimeError",
    "ValueError",
    "KeyError",
    "LookupError",
    "TypeError",
];

const IMPURE_IMPORT_HINT: &str = "move effectful imports to an adapter outside the strict core";
const IMPURE_CALL_HINT: &str = "pass observed clock, environment, randomness, or I/O values from their effect owner; injected callables can still perform effects";
const ASYNC_HINT: &str =
    "async syntax is rejected by this rule; keep orchestration at its service or adapter owner";
const UNFROZEN_HINT: &str = "use `@dataclass(frozen=True)` to prevent ordinary field rebinding; it does not freeze nested values";
const UNTYPED_HINT: &str = "annotate public parameters and return types with concrete types or typed dataclasses instead of `Any` or bare `dict`";
const PASSTHROUGH_HINT: &str =
    "have callers invoke the target directly, or give this function a real boundary responsibility";
const NESTED_ATTR_WRITE_HINT: &str = "mutate state through a method on the owning object or return a new value instead of reaching through attributes";
const NESTED_PATCH_HINT: &str =
    "inject the collaborator directly instead of patching through an attribute chain";
const WIDE_PUBLIC_SURFACE_HINT: &str =
    "split the module into smaller cohesive modules or mark internal helpers private with `_`";
const WIDE_PARAMS_HINT: &str =
    "group cohesive parameters into a `@dataclass(frozen=True)` value object";
const DEEP_ATTR_CHAIN_HINT: &str =
    "ask the immediate collaborator for the value via a method or pass only the needed slice";

fn call_alias(name: &str) -> &str {
    match name {
        "datetime.datetime.now" => "datetime.now",
        "datetime.datetime.utcnow" => "datetime.utcnow",
        "builtins.open" | "io.open" => "open",
        other => other,
    }
}

pub struct PurityConfig {
    pub impure_imports: FxHashSet<String>,
    pub impure_calls: FxHashSet<String>,
    pub pure_third_party: FxHashSet<String>,
    pub max_public_symbols: usize,
    pub max_params: usize,
    pub max_attr_hops: usize,
}

impl PurityConfig {
    pub fn from_policy(policy: &Policy) -> Self {
        let t = tables();
        let mut impure_imports: FxHashSet<String> =
            t.impure_stdlib.iter().map(|s| (*s).to_string()).collect();
        for s in policy.names("purity", "impure-imports") {
            impure_imports.insert(s);
        }
        let mut impure_calls: FxHashSet<String> = t
            .default_impure_calls
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        for s in policy.names("purity", "impure-calls") {
            impure_calls.insert(s);
        }
        let pure_third_party: FxHashSet<String> = policy
            .names("purity", "pure-third-party")
            .into_iter()
            .collect();
        Self {
            impure_imports,
            impure_calls,
            pure_third_party,
            max_public_symbols: policy.policy_int("purity", "max-public-symbols", 6),
            max_params: policy.policy_int("purity", "max-params", 6),
            max_attr_hops: policy.policy_int("purity", "max-attr-hops", 3),
        }
    }
}

pub struct PurityState<'a> {
    pub cfg: &'a PurityConfig,
    pub items: Vec<PurityItem>,
    pub env_lines: FxHashSet<usize>,
    pub path_vars: FxHashSet<String>,
    pub annotation_ranges: FxHashSet<TextRange>,
    pub call_func_ranges: FxHashSet<TextRange>,
    pub enum_subsets: Vec<EnumSubsetUse>,
    pub defined_classes: FxHashSet<String>,
    pub current_path: &'a str,
}

impl<'a> PurityState<'a> {
    pub fn new(cfg: &'a PurityConfig, current_path: &'a str) -> Self {
        Self {
            cfg,
            items: Vec::new(),
            env_lines: FxHashSet::default(),
            path_vars: FxHashSet::default(),
            annotation_ranges: FxHashSet::default(),
            call_func_ranges: FxHashSet::default(),
            enum_subsets: Vec::new(),
            defined_classes: FxHashSet::default(),
            current_path,
        }
    }

    pub fn finalize_subsets(&mut self) -> Vec<EnumSubsetUse> {
        let defs = &self.defined_classes;
        std::mem::take(&mut self.enum_subsets)
            .into_iter()
            .filter(|u| !defs.contains(&u.cls_name))
            .collect()
    }

    fn is_first_party_mod(&self, ctx: &ModuleContext<'_, '_>, name: &str) -> bool {
        let top = name.split('.').next().unwrap_or(name);
        if ctx.is_first_party_name(top) || ctx.resolve_module(top).is_some() {
            return true;
        }
        let dir = crate::model::parent_of(self.current_path);
        if dir.is_empty() {
            return false;
        }
        let files = &ctx.modules.universe.files;
        if files.contains(&format!("{dir}/{top}.py"))
            || files.contains(&format!("{dir}/{top}/__init__.py"))
        {
            return true;
        }
        let parts: Vec<&str> = dir.split('/').collect();
        for i in 0..parts.len() {
            let cand = format!("{}/scripts/{top}.py", parts[..=i].join("/"));
            if files.contains(&cand) {
                return true;
            }
        }
        false
    }

    fn is_impure_import(&self, ctx: &ModuleContext<'_, '_>, name: &str) -> (bool, String) {
        let top = name.split('.').next().unwrap_or(name);
        if self.is_first_party_mod(ctx, top) {
            return (false, top.to_string());
        }
        let parts: Vec<&str> = name.split('.').collect();
        let t = tables();
        for i in (1..=parts.len()).rev() {
            let prefix = parts[..i].join(".");
            if t.impure_dotted_stdlib.contains(prefix.as_str()) {
                return (true, prefix);
            }
        }
        if t.impure_stdlib.contains(top) {
            return (true, top.to_string());
        }
        if t.allowed_stdlib.contains(top) {
            return (false, top.to_string());
        }
        if self.cfg.pure_third_party.contains(top) {
            return (false, top.to_string());
        }
        (true, top.to_string())
    }

    pub fn record_import(
        &mut self,
        imp: &ast::StmtImport,
        line: usize,
        ctx: &ModuleContext<'_, '_>,
    ) {
        for alias in &imp.names {
            let (mut impure, mut reported) = self.is_impure_import(ctx, alias.name.as_str());
            let top = alias.name.split('.').next().unwrap_or(alias.name.as_str());
            if !impure && self.cfg.impure_imports.contains(top) {
                impure = true;
                reported = top.to_string();
            }
            if impure {
                self.items.push(PurityItem {
                    line,
                    code: Code::ImpureCall,
                    key: format!("import {reported}"),
                    message: format!("impure import `{}` in strict module", alias.name),
                    hint: IMPURE_IMPORT_HINT.to_string(),
                });
            }
        }
    }

    pub fn record_import_from(
        &mut self,
        imp: &ast::StmtImportFrom,
        line: usize,
        ctx: &ModuleContext<'_, '_>,
    ) {
        let (0, Some(module)) = (imp.level, imp.module.as_ref()) else {
            return;
        };
        let mod_str = module.as_str();
        let top = mod_str.split('.').next().unwrap_or(mod_str);
        let mut seen = FxHashSet::default();
        for alias in &imp.names {
            let full = format!("{mod_str}.{}", alias.name);
            let (mut impure, mut reported) = self.is_impure_import(ctx, &full);
            if !impure && mod_str != full {
                let r = self.is_impure_import(ctx, mod_str);
                impure = r.0;
                reported = r.1;
            }
            if !impure
                && (self.cfg.impure_imports.contains(&full)
                    || self.cfg.impure_imports.contains(top))
            {
                impure = true;
                reported = top.to_string();
            }
            if impure && seen.insert(reported.clone()) {
                self.items.push(PurityItem {
                    line,
                    code: Code::ImpureCall,
                    key: format!("import {reported}"),
                    message: format!("impure import `{mod_str}` in strict module"),
                    hint: IMPURE_IMPORT_HINT.to_string(),
                });
            }
        }
    }

    pub fn mark_annotations(&mut self, suite: &[ast::Stmt]) {
        fn last_name(expr: &ast::Expr) -> &str {
            match expr {
                ast::Expr::Attribute(a) => a.attr.as_str(),
                ast::Expr::Name(n) => n.id.as_str(),
                _ => "",
            }
        }
        fn collect_type_nodes(expr: &ast::Expr, out: &mut FxHashSet<TextRange>) {
            struct TypeWalk<'o>(&'o mut FxHashSet<TextRange>);
            impl<'s, 'o> Visitor<'s> for TypeWalk<'o> {
                fn visit_expr(&mut self, e: &'s ast::Expr) {
                    if matches!(e, ast::Expr::Call(_)) {
                        return;
                    }
                    self.0.insert(e.range());
                    walk_expr(self, e);
                }
            }
            let mut tw = TypeWalk(out);
            tw.visit_expr(expr);
        }
        struct AnnMarker<'o>(&'o mut FxHashSet<TextRange>);
        impl<'s, 'o> Visitor<'s> for AnnMarker<'o> {
            fn visit_stmt(&mut self, s: &'s ast::Stmt) {
                match s {
                    ast::Stmt::FunctionDef(f) => {
                        for p in f.parameters.iter() {
                            if let Some(ann) = p.annotation() {
                                collect_type_nodes(ann, self.0);
                            }
                        }
                        if let Some(ref r) = f.returns {
                            collect_type_nodes(r, self.0);
                        }
                    }
                    ast::Stmt::AnnAssign(a) => {
                        collect_type_nodes(&a.annotation, self.0);
                        if let Some(ref v) = a.value
                            && last_name(&a.annotation) == "TypeAlias"
                        {
                            collect_type_nodes(v, self.0);
                        }
                    }
                    ast::Stmt::TypeAlias(ta) => {
                        collect_type_nodes(&ta.value, self.0);
                    }
                    _ => {}
                }
                walk_stmt(self, s);
            }
            fn visit_expr(&mut self, e: &'s ast::Expr) {
                if let ast::Expr::Call(c) = e {
                    let name = last_name(&c.func);
                    if (name == "isinstance" || name == "issubclass") && c.arguments.args.len() == 2
                    {
                        collect_type_nodes(&c.arguments.args[1], self.0);
                    } else if name == "cast" && c.arguments.args.len() == 2 {
                        collect_type_nodes(&c.arguments.args[0], self.0);
                    }
                }
                walk_expr(self, e);
            }
        }
        let mut m = AnnMarker(&mut self.annotation_ranges);
        for s in suite {
            m.visit_stmt(s);
        }
    }

    pub fn record_loop(
        &mut self,
        target: &ast::Expr,
        iter: &ast::Expr,
        dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    ) {
        if let ast::Expr::Name(n) = target
            && iterates_paths(iter, dotted, &self.path_vars)
        {
            self.path_vars.insert(n.id.to_string());
        }
    }

    pub fn record_env_access(&mut self, dotted_name: Option<&str>, line: usize) {
        if let Some(d) = dotted_name
            && (d == OS_ENVIRON || d.starts_with("os.environ."))
            && self.env_lines.insert(line)
        {
            self.items.push(PurityItem {
                line,
                code: Code::ImpureCall,
                key: OS_ENVIRON.to_string(),
                message: format!("impure environment access `{OS_ENVIRON}` in strict module"),
                hint: IMPURE_CALL_HINT.to_string(),
            });
        }
    }

    pub fn record_reference(
        &mut self,
        expr: &ast::Expr,
        line: usize,
        resolved: Option<&str>,
        dotted: &dyn Fn(&ast::Expr) -> Option<String>,
        unshadowed_open: bool,
    ) {
        let range = expr.range();
        if self.call_func_ranges.contains(&range) || self.annotation_ranges.contains(&range) {
            return;
        }
        let what = if unshadowed_open {
            Some("open".to_string())
        } else if let Some(res) = resolved {
            let norm = call_alias(res);
            if self.cfg.impure_calls.contains(norm) && norm != OS_ENVIRON {
                Some(norm.to_string())
            } else if let Some((owner, attr)) = res.rsplit_once('.')
                && PATH_CLASSES.contains(&owner)
                && (PATH_IO_METHODS.contains(&attr) || PATH_AMBIGUOUS_METHODS.contains(&attr))
            {
                Some(format!("Path.{attr}"))
            } else {
                None
            }
        } else if let ast::Expr::Attribute(a) = expr
            && (PATH_IO_METHODS.contains(&a.attr.as_str())
                || PATH_AMBIGUOUS_METHODS.contains(&a.attr.as_str()))
            && is_path_expr(&a.value, dotted, &self.path_vars)
        {
            Some(format!("Path.{}", a.attr))
        } else {
            None
        };
        if let Some(w) = what {
            self.items.push(PurityItem {
                line,
                code: Code::ImpureCall,
                message: format!("impure call `{w}` named without a call in strict module"),
                key: w,
                hint: IMPURE_CALL_HINT.to_string(),
            });
        }
    }

    pub fn record_call(
        &mut self,
        call: &ast::ExprCall,
        line: usize,
        callee: Option<&str>,
        dotted: &dyn Fn(&ast::Expr) -> Option<String>,
        unshadowed_open: bool,
        injected: bool,
    ) {
        self.call_func_ranges.insert(call.func.range());
        if unshadowed_open {
            self.items.push(PurityItem {
                line,
                code: Code::ImpureCall,
                key: "open".to_string(),
                message: "impure call `open` in strict module".to_string(),
                hint: IMPURE_CALL_HINT.to_string(),
            });
            return;
        }
        if let Some(c) = callee {
            let norm = call_alias(c);
            if self.cfg.impure_calls.contains(norm)
                || self.cfg.impure_calls.contains(c)
                || c.starts_with("random.")
            {
                if norm == OS_ENVIRON {
                    self.env_lines.insert(line);
                }
                self.items.push(PurityItem {
                    line,
                    code: Code::ImpureCall,
                    key: norm.to_string(),
                    message: format!("impure call `{norm}` in strict module"),
                    hint: IMPURE_CALL_HINT.to_string(),
                });
                return;
            }
        }
        let ast::Expr::Attribute(a) = &*call.func else {
            return;
        };
        if injected {
            return;
        }
        let attr = a.attr.as_str();
        let is_io = PATH_IO_METHODS.contains(&attr)
            && callee.is_none_or(|c| c.starts_with("pathlib.") || c.starts_with("Path."));
        let is_ambig = PATH_AMBIGUOUS_METHODS.contains(&attr)
            && is_path_expr(&a.value, dotted, &self.path_vars);
        if is_io || is_ambig {
            self.items.push(PurityItem {
                line,
                code: Code::ImpureCall,
                key: format!("Path.{attr}"),
                message: format!("impure filesystem call `Path.{attr}` in strict module"),
                hint: IMPURE_CALL_HINT.to_string(),
            });
        }
    }

    pub fn record_assign(
        &mut self,
        targets: &[&ast::Expr],
        value: Option<&ast::Expr>,
        annotation: Option<&ast::Expr>,
        dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    ) {
        if targets.len() != 1 {
            return;
        }
        let key = match targets[0] {
            ast::Expr::Name(n) => n.id.to_string(),
            ast::Expr::Attribute(a) => match &*a.value {
                ast::Expr::Name(n) => format!("{}.{}", n.id, a.attr),
                _ => return,
            },
            _ => return,
        };
        let from_ann = annotation.is_some_and(is_path_annotation);
        if from_ann || value.is_some_and(|v| is_path_expr(v, dotted, &self.path_vars)) {
            self.path_vars.insert(key.clone());
            if from_ann && matches!(targets[0], ast::Expr::Name(_)) {
                self.path_vars.insert(format!("self.{key}"));
            }
        }
    }

    pub fn record_function(&mut self, func: &ast::StmtFunctionDef, line: usize, top_level: bool) {
        for p in func
            .parameters
            .posonlyargs
            .iter()
            .chain(func.parameters.args.iter())
            .chain(func.parameters.kwonlyargs.iter())
        {
            if let Some(ref ann) = p.parameter.annotation
                && is_path_annotation(ann)
            {
                self.path_vars.insert(p.parameter.name.to_string());
            }
        }
        if func.is_async {
            self.items.push(PurityItem {
                line,
                code: Code::ImpureCall,
                key: format!("async def {}", func.name),
                message: format!("async function `{}` in strict module", func.name),
                hint: ASYNC_HINT.to_string(),
            });
        }
        record_params(&mut self.items, func, line, self.cfg.max_params);
        if !top_level || func.name.starts_with('_') {
            return;
        }
        record_pass_through(&mut self.items, func, line);
        for p in func.parameters.iter() {
            if let Some(ann) = p.annotation()
                && let Some(bad) = untyped_kind(ann)
            {
                let pname = p.name();
                self.items.push(PurityItem {
                    line,
                    code: Code::UntypedExport,
                    key: format!("def {}", func.name),
                    message: format!(
                        "public function `{}` parameter `{pname}` uses untyped `{bad}` annotation",
                        func.name
                    ),
                    hint: UNTYPED_HINT.to_string(),
                });
            }
        }
        if let Some(ref ret) = func.returns
            && let Some(bad) = untyped_kind(ret)
        {
            self.items.push(PurityItem {
                line,
                code: Code::UntypedExport,
                key: format!("def {}", func.name),
                message: format!(
                    "public function `{}` return type uses untyped `{bad}` annotation",
                    func.name
                ),
                hint: UNTYPED_HINT.to_string(),
            });
        }
    }

    pub fn record_class(
        &mut self,
        cls: &ast::StmtClassDef,
        line: usize,
        dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    ) {
        self.defined_classes.insert(cls.name.to_string());
        let is_dc_target = |e: &ast::Expr| -> bool {
            dotted(e).as_deref() == Some("dataclasses.dataclass")
                || matches!(e, ast::Expr::Name(n) if n.id.as_str() == "dataclass")
        };
        let mut unfrozen = false;
        for deco in &cls.decorator_list {
            match &deco.expression {
                ast::Expr::Call(c) => {
                    if !is_dc_target(&c.func) {
                        continue;
                    }
                    let frozen = c.arguments.keywords.iter().any(|k| {
                        k.arg.as_deref() == Some("frozen")
                            && matches!(&k.value, ast::Expr::BooleanLiteral(b) if b.value)
                    });
                    if !frozen {
                        unfrozen = true;
                        break;
                    }
                }
                other => {
                    if is_dc_target(other) {
                        unfrozen = true;
                        break;
                    }
                }
            }
        }
        if unfrozen {
            self.items.push(PurityItem {
                line,
                code: Code::UnfrozenValue,
                key: format!("class {}", cls.name),
                message: format!(
                    "@dataclass class `{}` in strict module must set frozen=True",
                    cls.name
                ),
                hint: UNFROZEN_HINT.to_string(),
            });
        }
    }

    pub fn record_module(&mut self, suite: &[ast::Stmt], line_index: &LineIndex) {
        let public_count = count_public_behavioral(suite);
        if public_count > self.cfg.max_public_symbols {
            self.items.push(PurityItem {
                line: 1,
                code: Code::WidePublicSurface,
                key: "public-surface".to_string(),
                message: format!(
                    "module defines {public_count} public behavioral symbols (max {} in strict mode)",
                    self.cfg.max_public_symbols
                ),
                hint: WIDE_PUBLIC_SURFACE_HINT.to_string(),
            });
        }
        record_deep_attr_chains(&mut self.items, suite, line_index, self.cfg.max_attr_hops);
    }

    pub fn record_enum_subsets(&mut self, comp: &ast::ExprCompare, line: usize) {
        let enum_member_pair = |e: &ast::Expr| -> Option<(String, String)> {
            let ast::Expr::Attribute(a) = e else {
                return None;
            };
            let attr = a.attr.as_str();
            if attr.is_empty()
                || !attr.chars().any(|c| c.is_alphabetic())
                || attr != attr.to_uppercase()
            {
                return None;
            }
            let cls_name = match &*a.value {
                ast::Expr::Name(n) => n.id.as_str(),
                ast::Expr::Attribute(inner) => inner.attr.as_str(),
                _ => return None,
            };
            let first = cls_name.chars().next()?;
            if !first.is_uppercase()
                || cls_name == cls_name.to_uppercase()
                || cls_name.contains('_')
            {
                return None;
            }
            Some((cls_name.to_string(), attr.to_string()))
        };
        fn collection_elts(expr: &ast::Expr) -> Option<&[ast::Expr]> {
            match expr {
                ast::Expr::Tuple(t) => Some(&t.elts),
                ast::Expr::Set(s) => Some(&s.elts),
                ast::Expr::List(l) => Some(&l.elts),
                ast::Expr::Call(c) => {
                    if matches!(&*c.func, ast::Expr::Name(n) if n.id.as_str() == "frozenset")
                        && c.arguments.args.len() == 1
                    {
                        match &c.arguments.args[0] {
                            ast::Expr::Tuple(t) => Some(&t.elts),
                            ast::Expr::Set(s) => Some(&s.elts),
                            ast::Expr::List(l) => Some(&l.elts),
                            _ => None,
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        for (op, comparator) in comp.ops.iter().zip(comp.comparators.iter()) {
            if !matches!(op, ast::CmpOp::In | ast::CmpOp::NotIn) {
                continue;
            }
            let Some(elts) = collection_elts(comparator) else {
                continue;
            };
            if elts.is_empty() {
                continue;
            }
            let mut cls_names = BTreeSet::new();
            let mut members = BTreeSet::new();
            let mut all_ok = true;
            for e in elts {
                if let Some((cn, m)) = enum_member_pair(e) {
                    cls_names.insert(cn);
                    members.insert(m);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok && cls_names.len() == 1 && members.len() >= 2 {
                let cls_name = cls_names.into_iter().next().unwrap();
                self.enum_subsets.push(EnumSubsetUse {
                    line,
                    cls_name,
                    members: members.into_iter().collect(),
                });
            }
        }
    }
}

pub fn record_attr_write(items: &mut Vec<PurityItem>, target: &ast::ExprAttribute, line: usize) {
    if matches!(&*target.value, ast::Expr::Attribute(_)) {
        let chain = unparse_compact(&ast::Expr::Attribute(target.clone()));
        items.push(PurityItem {
            line,
            code: Code::NestedAttrWrite,
            message: format!(
                "nested attribute mutation `{chain}` reaches through an intermediate object"
            ),
            key: chain,
            hint: NESTED_ATTR_WRITE_HINT.to_string(),
        });
    }
}

pub fn record_nested_patch(
    items: &mut Vec<PurityItem>,
    first: Option<&ast::Expr>,
    name: Option<&str>,
    line: usize,
    form: &str,
    is_module: bool,
) {
    let Some(first) = first else {
        return;
    };
    if let ast::Expr::StringLiteral(sl) = first {
        let full = match name {
            Some(n) => format!("{}.{n}", sl.value.to_str()),
            None => sl.value.to_str().to_string(),
        };
        if full.matches('.').count() > 1 {
            items.push(PurityItem {
                line,
                code: Code::NestedPatchTarget,
                message: format!(
                    "{form} on nested target `{full}` reaches through an intermediate attribute"
                ),
                key: full,
                hint: NESTED_PATCH_HINT.to_string(),
            });
        }
    } else if matches!(first, ast::Expr::Attribute(_)) && !is_module {
        let base = unparse_compact(first);
        let full = match name {
            Some(n) => format!("{base}.{n}"),
            None => base,
        };
        items.push(PurityItem {
            line,
            code: Code::NestedPatchTarget,
            message: format!(
                "{form} on nested target `{full}` reaches through an intermediate attribute"
            ),
            key: full,
            hint: NESTED_PATCH_HINT.to_string(),
        });
    }
}

pub fn path_annotated(annotation: Option<&ast::Expr>) -> bool {
    let Some(ann) = annotation else {
        return false;
    };
    struct Finder(bool);
    impl<'s> Visitor<'s> for Finder {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if self.0 {
                return;
            }
            match e {
                ast::Expr::Name(n) if PATH_TYPES.contains(&n.id.as_str()) => self.0 = true,
                ast::Expr::Attribute(a) if PATH_TYPES.contains(&a.attr.as_str()) => self.0 = true,
                _ => walk_expr(self, e),
            }
        }
    }
    let mut f = Finder(false);
    f.visit_expr(ann);
    f.0
}

fn is_path_annotation(ann: &ast::Expr) -> bool {
    let owned: Option<ast::Expr> = if let ast::Expr::StringLiteral(sl) = ann {
        parse_expression(sl.value.to_str())
            .ok()
            .map(|p| *p.into_syntax().body)
    } else {
        None
    };
    let target = owned.as_ref().unwrap_or(ann);
    struct Finder(bool);
    impl<'s> Visitor<'s> for Finder {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if self.0 {
                return;
            }
            match e {
                ast::Expr::Name(n)
                    if matches!(n.id.as_str(), "Path" | "PurePath" | "PosixPath") =>
                {
                    self.0 = true
                }
                ast::Expr::Attribute(a)
                    if matches!(a.attr.as_str(), "Path" | "PurePath" | "PosixPath") =>
                {
                    self.0 = true
                }
                _ => walk_expr(self, e),
            }
        }
    }
    let mut f = Finder(false);
    f.visit_expr(target);
    f.0
}

fn untyped_kind(ann: &ast::Expr) -> Option<&'static str> {
    let owned: Option<ast::Expr> = if let ast::Expr::StringLiteral(sl) = ann {
        parse_expression(sl.value.to_str())
            .ok()
            .map(|p| *p.into_syntax().body)
    } else {
        None
    };
    let target = owned.as_ref().unwrap_or(ann);
    struct Finder {
        has_any: bool,
        subscripted: FxHashSet<TextRange>,
        bare_dicts: Vec<TextRange>,
    }
    impl<'s> Visitor<'s> for Finder {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            match e {
                ast::Expr::Subscript(s) => {
                    self.subscripted.insert(s.value.range());
                }
                ast::Expr::Name(n) => {
                    if n.id.as_str() == "Any" {
                        self.has_any = true;
                    } else if matches!(n.id.as_str(), "dict" | "Dict") {
                        self.bare_dicts.push(n.range);
                    }
                }
                ast::Expr::Attribute(a) => {
                    if a.attr.as_str() == "Any" {
                        self.has_any = true;
                    } else if matches!(a.attr.as_str(), "dict" | "Dict") {
                        self.bare_dicts.push(a.range);
                    }
                }
                _ => {}
            }
            walk_expr(self, e);
        }
    }
    let mut f = Finder {
        has_any: false,
        subscripted: FxHashSet::default(),
        bare_dicts: Vec::new(),
    };
    f.visit_expr(target);
    if f.has_any {
        return Some("Any");
    }
    if f.bare_dicts.iter().any(|r| !f.subscripted.contains(r)) {
        return Some("dict");
    }
    None
}

fn is_path_expr(
    expr: &ast::Expr,
    dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    path_vars: &FxHashSet<String>,
) -> bool {
    match expr {
        ast::Expr::Name(n) => path_vars.contains(n.id.as_str()),
        ast::Expr::Call(c) => {
            if let Some(t) = dotted(&c.func)
                && matches!(
                    t.as_str(),
                    "pathlib.Path"
                        | "pathlib.PosixPath"
                        | "Path"
                        | "pathlib.Path.home"
                        | "pathlib.Path.cwd"
                )
            {
                return true;
            }
            if let ast::Expr::Attribute(a) = &*c.func
                && PATH_DERIVED.contains(&a.attr.as_str())
            {
                return is_path_expr(&a.value, dotted, path_vars);
            }
            false
        }
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Div) => {
            is_path_expr(&b.left, dotted, path_vars)
        }
        ast::Expr::Subscript(s) => {
            if let ast::Expr::Attribute(a) = &*s.value {
                a.attr.as_str() == "parents" && is_path_expr(&a.value, dotted, path_vars)
            } else {
                false
            }
        }
        ast::Expr::Attribute(a) => {
            if a.attr.as_str() == "parent" {
                is_path_expr(&a.value, dotted, path_vars)
            } else if let ast::Expr::Name(n) = &*a.value {
                path_vars.contains(&format!("{}.{}", n.id, a.attr))
            } else {
                false
            }
        }
        _ => false,
    }
}

fn iterates_paths(
    expr: &ast::Expr,
    dotted: &dyn Fn(&ast::Expr) -> Option<String>,
    path_vars: &FxHashSet<String>,
) -> bool {
    match expr {
        ast::Expr::Name(n) => path_vars.contains(n.id.as_str()),
        ast::Expr::Call(c) => {
            if let ast::Expr::Attribute(a) = &*c.func
                && PATH_ITERATORS.contains(&a.attr.as_str())
            {
                return is_path_expr(&a.value, dotted, path_vars);
            }
            let spelled = match &*c.func {
                ast::Expr::Name(n) => n.id.to_string(),
                ast::Expr::Attribute(a) => match &*a.value {
                    ast::Expr::Name(n) => format!("{}.{}", n.id, a.attr),
                    _ => String::new(),
                },
                _ => String::new(),
            };
            if (PATH_WRAPPERS.contains(&spelled.as_str()) || spelled == "dict.fromkeys")
                && let Some(first) = c.arguments.args.first()
            {
                return iterates_paths(first, dotted, path_vars);
            }
            false
        }
        _ => false,
    }
}

fn decorator_tail(expr: &ast::Expr) -> &str {
    let target = match expr {
        ast::Expr::Call(c) => &*c.func,
        other => other,
    };
    match target {
        ast::Expr::Name(n) => n.id.as_str(),
        ast::Expr::Attribute(a) => a.attr.as_str(),
        _ => "",
    }
}

fn is_overload(func: &ast::StmtFunctionDef) -> bool {
    func.decorator_list
        .iter()
        .any(|d| decorator_tail(&d.expression) == "overload")
}

fn record_params(
    items: &mut Vec<PurityItem>,
    func: &ast::StmtFunctionDef,
    line: usize,
    max_params: usize,
) {
    if is_overload(func) {
        return;
    }
    let p = &func.parameters;
    let mut params: Vec<&str> = p
        .posonlyargs
        .iter()
        .chain(p.args.iter())
        .chain(p.kwonlyargs.iter())
        .map(|a| a.parameter.name.as_str())
        .collect();
    if matches!(params.first(), Some(&"self" | &"cls")) {
        params.remove(0);
    }
    let total = params.len() + usize::from(p.vararg.is_some()) + usize::from(p.kwarg.is_some());
    if total > max_params {
        items.push(PurityItem {
            line,
            code: Code::WideParams,
            key: format!("def {}", func.name),
            message: format!(
                "function `{}` has {total} parameters (max {max_params} in strict mode)",
                func.name
            ),
            hint: WIDE_PARAMS_HINT.to_string(),
        });
    }
}

fn record_pass_through(items: &mut Vec<PurityItem>, func: &ast::StmtFunctionDef, line: usize) {
    if func.name.starts_with('_')
        || func.name.starts_with("test_")
        || !func.decorator_list.is_empty()
    {
        return;
    }
    let start = if matches!(func.body.first(), Some(ast::Stmt::Expr(e)) if matches!(&*e.value, ast::Expr::StringLiteral(_)))
    {
        1
    } else {
        0
    };
    let stmts = &func.body[start..];
    if stmts.len() != 1 {
        return;
    }
    let ast::Stmt::Return(r) = &stmts[0] else {
        return;
    };
    let Some(ast::Expr::Call(call)) = r.value.as_deref() else {
        return;
    };
    let simple_func = matches!(&*call.func, ast::Expr::Name(_))
        || matches!(&*call.func, ast::Expr::Attribute(a) if matches!(&*a.value, ast::Expr::Name(_)));
    if !simple_func {
        return;
    }
    let p = &func.parameters;
    if p.iter().any(|x| x.default().is_some()) {
        return;
    }
    let mut expected = Vec::new();
    for a in p.posonlyargs.iter().chain(p.args.iter()) {
        expected.push(a.parameter.name.to_string());
    }
    if let Some(ref v) = p.vararg {
        expected.push(format!("*{}", v.name));
    }
    for a in &p.kwonlyargs {
        expected.push(a.parameter.name.to_string());
    }
    if let Some(ref k) = p.kwarg {
        expected.push(format!("**{}", k.name));
    }
    let mut forwarded = Vec::new();
    for a in &call.arguments.args {
        match a {
            ast::Expr::Name(n) => forwarded.push(n.id.to_string()),
            ast::Expr::Starred(s) => {
                if let ast::Expr::Name(n) = &*s.value {
                    forwarded.push(format!("*{}", n.id));
                } else {
                    return;
                }
            }
            _ => return,
        }
    }
    for kw in &call.arguments.keywords {
        match (&kw.arg, &kw.value) {
            (None, ast::Expr::Name(n)) => forwarded.push(format!("**{}", n.id)),
            (Some(arg), ast::Expr::Name(n)) if arg.as_str() == n.id.as_str() => {
                forwarded.push(arg.to_string())
            }
            _ => return,
        }
    }
    if !expected.is_empty() && forwarded == expected {
        items.push(PurityItem {
            line,
            code: Code::PassThroughFunction,
            key: func.name.to_string(),
            message: format!(
                "public function `{}` is a pass-through wrapper with no independent logic",
                func.name
            ),
            hint: PASSTHROUGH_HINT.to_string(),
        });
    }
}

fn base_tail(expr: &ast::Expr) -> &str {
    let target = match expr {
        ast::Expr::Subscript(s) => &*s.value,
        other => other,
    };
    match target {
        ast::Expr::Name(n) => n.id.as_str(),
        ast::Expr::Attribute(a) => a.attr.as_str(),
        _ => "",
    }
}

fn is_exempt_class(cls: &ast::StmtClassDef) -> bool {
    if cls.name.ends_with("Error") || cls.name.ends_with("Exception") {
        return true;
    }
    for deco in &cls.decorator_list {
        if let ast::Expr::Call(c) = &deco.expression
            && decorator_tail(&deco.expression) == "dataclass"
            && c.arguments.keywords.iter().any(|k| {
                k.arg.as_deref() == Some("frozen")
                    && matches!(&k.value, ast::Expr::BooleanLiteral(b) if b.value)
            })
        {
            return true;
        }
    }
    if let Some(ref args) = cls.arguments {
        for base in &args.args {
            let tail = base_tail(base);
            if DATA_BASES.contains(&tail) || tail.ends_with("Error") || tail.ends_with("Exception")
            {
                return true;
            }
        }
    }
    false
}

fn count_public_behavioral(suite: &[ast::Stmt]) -> usize {
    let mut data_classes = FxHashSet::default();
    let mut count = 0usize;
    for stmt in suite {
        match stmt {
            ast::Stmt::ClassDef(c) => {
                let inherits_data = c.arguments.as_ref().is_some_and(|args| {
                    args.args
                        .iter()
                        .any(|b| data_classes.contains(base_tail(b)))
                });
                if is_exempt_class(c) || inherits_data {
                    data_classes.insert(c.name.as_str());
                    continue;
                }
                if !c.name.starts_with('_') {
                    count += 1;
                }
            }
            ast::Stmt::FunctionDef(f) if !f.name.starts_with('_') && !is_overload(f) => {
                count += 1;
            }
            _ => {}
        }
    }
    count
}

fn record_deep_attr_chains(
    items: &mut Vec<PurityItem>,
    suite: &[ast::Stmt],
    line_index: &LineIndex,
    max_attr_hops: usize,
) {
    struct PreWalk {
        prefixes: FxHashSet<String>,
        parent_values: FxHashSet<TextRange>,
        call_funcs: FxHashSet<TextRange>,
    }
    impl<'s> Visitor<'s> for PreWalk {
        fn visit_stmt(&mut self, s: &'s ast::Stmt) {
            if let ast::Stmt::Import(imp) = s {
                for a in &imp.names {
                    if a.asname.is_none() && a.name.contains('.') {
                        let parts: Vec<&str> = a.name.split('.').collect();
                        for k in 2..=parts.len() {
                            self.prefixes.insert(parts[..k].join("."));
                        }
                    }
                }
            }
            walk_stmt(self, s);
        }
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            match e {
                ast::Expr::Attribute(a) => {
                    self.parent_values.insert(a.value.range());
                }
                ast::Expr::Call(c) => {
                    self.call_funcs.insert(c.func.range());
                }
                _ => {}
            }
            walk_expr(self, e);
        }
    }
    let mut pw = PreWalk {
        prefixes: FxHashSet::default(),
        parent_values: FxHashSet::default(),
        call_funcs: FxHashSet::default(),
    };
    for s in suite {
        pw.visit_stmt(s);
    }

    struct ChainWalk<'a> {
        pw: &'a PreWalk,
        line_index: &'a LineIndex,
        max_attr_hops: usize,
        items: &'a mut Vec<PurityItem>,
    }
    impl<'s, 'a> Visitor<'s> for ChainWalk<'a> {
        fn visit_expr(&mut self, e: &'s ast::Expr) {
            if let ast::Expr::Attribute(a) = e
                && matches!(a.ctx, ast::ExprContext::Load)
                && !self.pw.parent_values.contains(&a.range)
                && let Some((root_name, attrs)) = dotted_chain(e)
            {
                let eff_slice = if self.pw.call_funcs.contains(&a.range) {
                    &attrs[..attrs.len().saturating_sub(1)]
                } else {
                    attrs.as_slice()
                };
                // strip module hops
                let mut parts = vec![root_name];
                parts.extend_from_slice(eff_slice);
                let mut eff_len = eff_slice.len();
                for k in (2..=parts.len()).rev() {
                    if self.pw.prefixes.contains(&parts[..k].join(".")) {
                        eff_len = parts.len() - k;
                        break;
                    }
                }
                if eff_len > self.max_attr_hops {
                    let mut full = root_name.to_string();
                    for at in &attrs {
                        full.push('.');
                        full.push_str(at);
                    }
                    let line = self.line_index.line_index(a.range.start()).get();
                    self.items.push(PurityItem {
                        line,
                        code: Code::DeepAttrChain,
                        message: format!(
                            "attribute chain `{full}` has {eff_len} hops (max {} in strict mode)",
                            self.max_attr_hops
                        ),
                        key: full,
                        hint: DEEP_ATTR_CHAIN_HINT.to_string(),
                    });
                }
            }
            walk_expr(self, e);
        }
    }
    let mut cw = ChainWalk {
        pw: &pw,
        line_index,
        max_attr_hops,
        items,
    };
    for s in suite {
        cw.visit_stmt(s);
    }
}

pub fn unparse_compact(expr: &ast::Expr) -> String {
    match expr {
        ast::Expr::Name(n) => n.id.to_string(),
        ast::Expr::Attribute(a) => format!("{}.{}", unparse_compact(&a.value), a.attr),
        ast::Expr::StringLiteral(s) => crate::model::py_repr(s.value.to_str()),
        ast::Expr::NumberLiteral(n) => match &n.value {
            ast::Number::Int(i) => i.to_string(),
            ast::Number::Float(f) => f.to_string(),
            ast::Number::Complex { real, imag } => format!("{real}+{imag}j"),
        },
        ast::Expr::BooleanLiteral(b) => if b.value { "True" } else { "False" }.to_string(),
        ast::Expr::NoneLiteral(_) => "None".to_string(),
        ast::Expr::Call(c) => {
            let args: Vec<String> = c.arguments.args.iter().map(unparse_compact).collect();
            let kws: Vec<String> = c
                .arguments
                .keywords
                .iter()
                .map(|k| match &k.arg {
                    Some(name) => format!("{name}={}", unparse_compact(&k.value)),
                    None => format!("**{}", unparse_compact(&k.value)),
                })
                .collect();
            let mut all = args;
            all.extend(kws);
            format!("{}({})", unparse_compact(&c.func), all.join(", "))
        }
        ast::Expr::Subscript(s) => {
            format!(
                "{}[{}]",
                unparse_compact(&s.value),
                unparse_compact(&s.slice)
            )
        }
        _ => "<expr>".to_string(),
    }
}
