use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use ruff_python_ast as ast;
use ruff_python_parser::parse_module;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::manifest::{Manifest, effective_purity};
use crate::model::{
    Code, Diagnostic, Fact, FactKind, FileScan, FixtureFunction, FixtureRequest, Sources, Unless,
    is_test_file, is_test_path, parent_of, py_repr,
};
use crate::policy::{POLICY, Policy};
use crate::py_resolve::{PythonModules, module_name_of_file, parse_module_imports};
use crate::py_scanner::type_checking_message;
use crate::roles::select_packages;
use crate::rule::{in_ambient_scope, purity_debt, test_purity_mode};
use crate::tables::tables;

const REEXPORT_HOPS: usize = 12;
const SCOPE_FILE: &str = "path_scopes.toml";
const DEFAULT_IMPURE_FIXTURES: &[&str] = &["monkeypatch"];

fn module_of(dir: &str, file: &str) -> String {
    let stem = file.rsplit_once('.').map_or(file, |(s, _)| s);
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    if stem != "__init__" {
        parts.push(stem);
    }
    parts.join(".")
}

fn locate(modules: &PythonModules<'_>, target: &str) -> Option<(String, String, Vec<String>)> {
    let ctx = modules.context_for_module(target);
    let parts: Vec<&str> = target.split('.').collect();
    for end in (1..parts.len()).rev() {
        let dotted = parts[..end].join(".");
        if let Some(m) = ctx.resolve_module(&dotted)
            && let Some(file) = m.file
        {
            return Some((
                ctx.canonical_name(&dotted),
                file,
                parts[end..].iter().map(|s| (*s).to_string()).collect(),
            ));
        }
    }
    None
}

fn resolve_unless(
    modules: &PythonModules<'_>,
    target: &str,
    param: &str,
) -> Result<Unless, String> {
    let Some((_, file, member)) = locate(modules, target) else {
        return Err("names no tracked module".to_string());
    };
    if member.len() != 1 {
        return Err(format!(
            "is a method: `unless` is read for a module-level function only, in {file}"
        ));
    }
    let text = modules.universe.load_text(&file).unwrap_or_default();
    let Ok(parsed) = parse_module(&text) else {
        return Err(format!("is not a module-level function of {file}"));
    };
    let last = parsed.suite().iter().rev().find_map(|s| match s {
        ast::Stmt::FunctionDef(f) if f.name.as_str() == member[0] => Some(f),
        _ => None,
    });
    let Some(func) = last else {
        return Err(format!("is not a module-level function of {file}"));
    };
    let positional: Vec<&str> = func
        .parameters
        .posonlyargs
        .iter()
        .chain(func.parameters.args.iter())
        .map(|p| p.parameter.name.as_str())
        .collect();
    if let Some(pos) = positional.iter().position(|&n| n == param) {
        return Ok(Unless {
            parameter: param.to_string(),
            position: Some(pos),
        });
    }
    if func
        .parameters
        .kwonlyargs
        .iter()
        .any(|p| p.parameter.name.as_str() == param)
    {
        return Ok(Unless {
            parameter: param.to_string(),
            position: None,
        });
    }
    Err(format!("names no parameter {}", py_repr(param)))
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word(text: &str, word: &str) -> bool {
    let tb = text.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || wb.len() > tb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = text[start..].find(word) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_word_char(tb[abs - 1]);
        let after = abs + wb.len();
        let after_ok = after == tb.len() || !is_word_char(tb[after]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn follow_readers(
    modules: &PythonModules<'_>,
    readers: &BTreeMap<String, String>,
    parsed: &mut FxHashMap<String, FxHashMap<String, String>>,
    py_texts: &FxHashMap<String, String>,
) -> Result<FxHashMap<String, String>, String> {
    let mut exported: FxHashMap<String, FxHashMap<String, String>> = FxHashMap::default();
    for (target, kind) in readers {
        if let Some((module, _, member)) = locate(modules, target) {
            let origin = format!("{module}.{}", member[0]);
            let tail = member[1..].join(".");
            exported
                .entry(origin)
                .or_default()
                .insert(tail, kind.clone());
        }
    }
    let mut seen_tokens: FxHashSet<String> = FxHashSet::default();
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut finished = false;
    for _ in 0..=REEXPORT_HOPS {
        let new_tokens: Vec<String> = exported
            .keys()
            .map(|o| o.rsplit('.').next().unwrap_or(o).to_string())
            .filter(|t| seen_tokens.insert(t.clone()))
            .collect();
        if !new_tokens.is_empty() {
            let hits: Vec<String> = modules
                .python_files
                .par_iter()
                .filter(|p| !is_test_path(p) && !candidates.contains(p.as_str()))
                .filter(|p| {
                    let text_opt = py_texts.get(p.as_str());
                    match text_opt {
                        Some(t) => new_tokens.iter().any(|tok| contains_word(t, tok)),
                        None => false,
                    }
                })
                .cloned()
                .collect();
            candidates.extend(hits);
        }
        let missing: Vec<&String> = candidates
            .iter()
            .filter(|p| !parsed.contains_key(p.as_str()))
            .collect();
        if !missing.is_empty() {
            let newly: Vec<(String, FxHashMap<String, String>)> = missing
                .par_iter()
                .map(|p| {
                    let text = py_texts.get(p.as_str()).map(|s| s.as_str()).unwrap_or("");
                    let ctx = modules.context(p);
                    (p.to_string(), parse_module_imports(text, p, &ctx.aliases))
                })
                .collect();
            for (p, imps) in newly {
                parsed.insert(p, imps);
            }
        }
        let mut grew = false;
        for path in &candidates {
            let (dir, file) = match path.rsplit_once('/') {
                Some((d, f)) => (d, f),
                None => ("", path.as_str()),
            };
            let mod_name = module_of(dir, file);
            for (local, origin) in &parsed[path] {
                if let Some(tails) = exported.get(origin).cloned() {
                    let dest = exported.entry(format!("{mod_name}.{local}")).or_default();
                    for (tail, kind) in tails {
                        if let std::collections::hash_map::Entry::Vacant(e) = dest.entry(tail) {
                            e.insert(kind);
                            grew = true;
                        }
                    }
                }
            }
        }
        if !grew {
            finished = true;
            break;
        }
    }
    if !finished {
        return Err(format!(
            "the re-exports of the listed readers need more than {REEXPORT_HOPS} rounds of the scan to follow (a chain of 12 modules is always followed); list the module that defines the reader instead"
        ));
    }
    let mut out = FxHashMap::default();
    for (origin, tails) in exported {
        for (tail, kind) in tails {
            let full = if tail.is_empty() {
                origin.clone()
            } else {
                format!("{origin}.{tail}")
            };
            out.insert(full, kind);
        }
    }
    Ok(out)
}

pub fn python_sources(
    manifests: &BTreeMap<String, Manifest>,
    policy: &Policy,
    modules: &PythonModules<'_>,
    py_texts: &FxHashMap<String, String>,
) -> Result<Sources, String> {
    let mut names = FxHashMap::default();
    let mut calls = FxHashMap::default();
    for (dir, m) in manifests {
        for (file, kinds) in &m.state {
            let mod_name = module_of(dir, file);
            for kind in kinds {
                for name in policy.names("ambient", kind) {
                    if let Some(fn_name) = name.strip_suffix("()") {
                        calls.insert(format!("{mod_name}.{fn_name}"), kind.clone());
                    } else {
                        names.insert(format!("{mod_name}.{name}"), kind.clone());
                    }
                }
            }
        }
    }
    let mut call_readers = BTreeMap::new();
    let mut name_readers = BTreeMap::new();
    for kind in policy.reader_kinds() {
        for name in policy.reasons("ambient-readers", &kind).keys() {
            if let Some(stripped) = name.strip_suffix("()") {
                call_readers.insert(stripped.to_string(), kind.clone());
            } else {
                name_readers.insert(name.clone(), kind.clone());
            }
        }
    }
    let mut parsed = FxHashMap::default();
    if !call_readers.is_empty() {
        calls.extend(follow_readers(
            modules,
            &call_readers,
            &mut parsed,
            py_texts,
        )?);
    }
    let mut uses = FxHashSet::default();
    if !name_readers.is_empty() {
        let followed = follow_readers(modules, &name_readers, &mut parsed, py_texts)?;
        for (k, v) in followed {
            uses.insert(k.clone());
            names.insert(k, v);
        }
    }
    let mut unless = FxHashMap::default();
    for kind in policy.reader_kinds() {
        for (name, param) in policy.unless_for("ambient-readers", &kind) {
            let target = name.strip_suffix("()").unwrap_or(&name);
            if let Ok(u) = resolve_unless(modules, target, &param) {
                let canon = modules.context_for_module(target).canonical_name(target);
                unless.insert(canon, u);
            }
        }
    }
    Ok(Sources {
        names,
        calls,
        uses,
        unless,
    })
}

fn def_kind(modules: &PythonModules<'_>, file: &str, name: &str) -> Option<&'static str> {
    let text = modules.universe.load_text(file).ok()?;
    let parsed = parse_module(&text).ok()?;
    let mut found = None;
    for stmt in parsed.suite() {
        match stmt {
            ast::Stmt::FunctionDef(f) if f.name.as_str() == name => found = Some("function"),
            ast::Stmt::ClassDef(c) if c.name.as_str() == name => found = Some("class"),
            ast::Stmt::Assign(a)
                if a.targets
                    .iter()
                    .any(|t| matches!(t, ast::Expr::Name(n) if n.id.as_str() == name)) =>
            {
                found = Some("value")
            }
            ast::Stmt::AnnAssign(a) if matches!(&*a.target, ast::Expr::Name(n) if n.id.as_str() == name) => {
                found = Some("value")
            }
            _ => {}
        }
    }
    found
}

fn spelling_problem(
    modules: &PythonModules<'_>,
    file: &str,
    member: &[String],
    target: &str,
    call: bool,
) -> Option<String> {
    if member.len() != 1 {
        return if call {
            None
        } else {
            Some(format!(
                "`{}` is a method: list it as `{target}()`",
                member.join(".")
            ))
        };
    }
    let name = &member[0];
    let kind = def_kind(modules, file, name);
    if call && kind == Some("value") {
        return Some(format!(
            "`{name}` is a value, not a callable: list it as `{target}`, without `()`"
        ));
    }
    if !call && kind == Some("function") {
        return Some(format!("`{name}` is a function: list it as `{target}()`"));
    }
    None
}

pub fn stale_readers(modules: &PythonModules<'_>, policy: &Policy) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for kind in policy.reader_kinds() {
        let spared = policy.unless_for("ambient-readers", &kind);
        for name in policy.reasons("ambient-readers", &kind).keys() {
            let call = name.ends_with("()");
            let target = name.strip_suffix("()").unwrap_or(name);
            let mut problem = match locate(modules, target) {
                None => Some("names no tracked module".to_string()),
                Some((mod_name, file, member)) => {
                    let bindings = modules.module_bindings(&file);
                    let head = &member[0];
                    if bindings.dynamic {
                        None
                    } else if member.len() == 1 && bindings.defined.contains(head) {
                        spelling_problem(modules, &file, &member, target, call)
                    } else if member.len() == 1 {
                        if bindings.imported.contains(head) {
                            Some(format!(
                                "`{head}` is imported by {file}, not defined there; list the module that defines it"
                            ))
                        } else {
                            Some(format!("`{head}` is not defined in {file}"))
                        }
                    } else {
                        match bindings.classes.iter().find(|c| c.name == *head) {
                            None => Some(format!(
                                "names no module `{mod_name}.{head}` and no class `{head}` in {file}"
                            )),
                            Some(cls) => {
                                if member.len() == 2 && cls.methods.contains(&member[1]) {
                                    spelling_problem(modules, &file, &member, target, call)
                                } else {
                                    Some(format!(
                                        "class `{head}` in {file} defines no `{}`",
                                        member[1..].join(".")
                                    ))
                                }
                            }
                        }
                    }
                }
            };
            let mut hint = "remove the entry, or fix the name if the function moved";
            if problem.is_none()
                && let Some(param) = spared.get(name)
                && let Err(e) = resolve_unless(modules, target, param)
            {
                problem = Some(e);
                hint = "fix the parameter name, or drop the `unless` clause";
            }
            if let Some(p) = problem {
                found.push(Diagnostic::with_hints(
                    POLICY,
                    policy.line_of(name, None),
                    Code::StaleReader,
                    format!("[ambient-readers.{kind}] {} {p}", py_repr(name)),
                    vec![hint.to_string()],
                ));
            }
        }
    }
    found
}

// --- Fixture Index & Facts & Mounts ---

struct FixtureIndex<'a, 'u> {
    modules: &'a PythonModules<'u>,
    defined: FxHashMap<String, FxHashSet<String>>,
    plugins: FxHashMap<String, Vec<String>>,
    plugin_cache: std::cell::RefCell<FxHashMap<String, Vec<String>>>,
}

impl<'a, 'u> FixtureIndex<'a, 'u> {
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

    fn candidates(&self, name: &str, test_path: &str) -> Vec<String> {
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
        let mut out = Vec::new();
        for p in &visible {
            if self.defined.get(p).is_some_and(|s| s.contains(name)) {
                out.push(p.clone());
            }
        }
        let mut seen_plug = FxHashSet::default();
        for p in &visible {
            for plug in self.plugin_files(p, None) {
                if !visible.contains(&plug)
                    && self.defined.get(&plug).is_some_and(|s| s.contains(name))
                    && seen_plug.insert(plug.clone())
                {
                    out.push(plug);
                }
            }
        }
        out
    }

    fn definer(&self, req: &FixtureRequest, src: &str) -> Option<String> {
        if !req.skip_self {
            if self.defined.get(src).is_some_and(|s| s.contains(&req.name)) {
                return None;
            }
            for plug in self.plugin_files(src, None) {
                if self
                    .defined
                    .get(&plug)
                    .is_some_and(|s| s.contains(&req.name))
                {
                    return Some(plug);
                }
            }
        }
        let mut dir = parent_of(src);
        if req.skip_self && src.ends_with("conftest.py") {
            dir = parent_of(dir);
        }
        loop {
            let conftest = if dir.is_empty() {
                "conftest.py".to_string()
            } else {
                format!("{dir}/conftest.py")
            };
            if self.defined.contains_key(&conftest) && conftest != src {
                if self
                    .defined
                    .get(&conftest)
                    .is_some_and(|s| s.contains(&req.name))
                {
                    return Some(conftest);
                }
                for plug in self.plugin_files(&conftest, None) {
                    if self
                        .defined
                        .get(&plug)
                        .is_some_and(|s| s.contains(&req.name))
                    {
                        return Some(plug);
                    }
                }
            }
            if dir.is_empty() {
                return None;
            }
            dir = parent_of(dir);
        }
    }
}

fn build_fixture_index<'a, 'u>(
    modules: &'a PythonModules<'u>,
    scans: &BTreeMap<String, FileScan>,
) -> FixtureIndex<'a, 'u> {
    let mut defined = FxHashMap::default();
    let mut plugins = FxHashMap::default();
    for (path, scan) in scans {
        let Some(ref py) = scan.python else {
            continue;
        };
        if !py.fixtures.defs.is_empty()
            || path.ends_with("conftest.py")
            || !py.fixtures.plugins.is_empty()
        {
            let mut set: FxHashSet<String> = py.fixtures.defs.iter().cloned().collect();
            for imp in &py.imported {
                set.insert(imp.clone());
            }
            defined.insert(path.clone(), set);
        }
        if !py.fixtures.plugins.is_empty() {
            plugins.insert(
                path.clone(),
                py.fixtures.plugins.iter().map(|(n, _)| n.clone()).collect(),
            );
        }
    }
    FixtureIndex {
        modules,
        defined,
        plugins,
        plugin_cache: std::cell::RefCell::new(FxHashMap::default()),
    }
}

pub fn python_facts(
    modules: &PythonModules<'_>,
    scans: &BTreeMap<String, FileScan>,
    judged: &[&FileScan],
    only: Option<&FxHashSet<String>>,
) -> Result<(Vec<Fact>, Vec<Diagnostic>), String> {
    let idx = build_fixture_index(modules, scans);
    let mut facts = Vec::new();
    for scan in judged {
        if let Some(ref py) = scan.python {
            for req in &py.fixtures.requests {
                if let Some(target) = idx.definer(req, &scan.path)
                    && target != scan.path
                {
                    facts.push(Fact {
                        src: scan.path.clone(),
                        dst: target,
                        line: req.line,
                        kind: FactKind::Fixture,
                        names: vec![req.name.clone()],
                        detail: format!("fixture {}", req.name),
                    });
                }
            }
        }
    }
    // mount_facts (path_scopes.toml)
    let mut problems = Vec::new();
    for path in &modules.universe.files_sorted {
        if crate::model::basename(path) != SCOPE_FILE
            || only.is_some_and(|c| !c.contains(path.as_str()))
        {
            continue;
        }
        let text = modules.universe.load_text(path).unwrap_or_default();
        let doc: toml::Value =
            toml::from_str(&text).map_err(|e| format!("{path}: invalid TOML: {e}"))?;
        let Some(tbl) = doc.as_table() else {
            return Err(format!("{path}: invalid TOML: root must be a table"));
        };
        let lines: Vec<&str> = text.lines().collect();
        for (mod_name, scope) in tbl {
            let nonempty = match scope {
                toml::Value::Array(a) => !a.is_empty(),
                toml::Value::String(s) => !s.is_empty(),
                toml::Value::Table(t) => !t.is_empty(),
                toml::Value::Boolean(b) => *b,
                _ => false,
            };
            if !nonempty {
                continue;
            }
            let line = lines
                .iter()
                .enumerate()
                .find(|(_, l)| {
                    let t = l.trim_start();
                    t.starts_with(&format!("\"{mod_name}\""))
                        || t.starts_with(&format!("'{mod_name}'"))
                        || t.starts_with(&format!("{mod_name} "))
                })
                .map(|(i, _)| i + 1)
                .unwrap_or(1);
            match modules.resolve_module_root(mod_name).and_then(|m| m.file) {
                None => problems.push(Diagnostic::plain(
                    path,
                    line,
                    Code::UnresolvedImport,
                    format!(
                        "{path} mounts {}, which is not a module of this checkout",
                        py_repr(mod_name)
                    ),
                )),
                Some(file) => facts.push(Fact {
                    src: path.clone(),
                    dst: file,
                    line,
                    kind: FactKind::Plugin,
                    names: Vec::new(),
                    detail: format!("path_scopes mount {mod_name}"),
                }),
            }
        }
    }
    Ok((facts, problems))
}

fn is_module_impure(
    mod_name: &str,
    modules: &PythonModules<'_>,
    manifests: &BTreeMap<String, Manifest>,
    pure_third_party: &FxHashSet<String>,
) -> bool {
    let top = mod_name.split('.').next().unwrap_or(mod_name);
    if modules.is_first_party_root(top) || modules.resolve_module_root(mod_name).is_some() {
        return match modules.resolve_module_root(mod_name).and_then(|m| m.file) {
            Some(file) => effective_purity(&file, manifests, false) == "off",
            None => false,
        };
    }
    let t = tables();
    let parts: Vec<&str> = mod_name.split('.').collect();
    for i in (1..=parts.len()).rev() {
        if t.impure_dotted_stdlib
            .contains(parts[..i].join(".").as_str())
        {
            return true;
        }
    }
    if t.impure_stdlib.contains(top) {
        return true;
    }
    if t.allowed_stdlib.contains(top) {
        false
    } else {
        !pure_third_party.contains(top)
    }
}

fn fn_direct_impure(
    f: &FixtureFunction,
    scan: &FileScan,
    modules: &PythonModules<'_>,
    manifests: &BTreeMap<String, Manifest>,
    pure_third_party: &FxHashSet<String>,
) -> bool {
    let t = tables();
    if f.is_async && f.registered.is_some() {
        return true;
    }
    if f.callees
        .iter()
        .any(|c| t.default_impure_calls.contains(c.as_str()))
    {
        return true;
    }
    if f.imported_modules
        .iter()
        .any(|m| is_module_impure(m, modules, manifests, pure_third_party))
    {
        return true;
    }
    if scan
        .ambient
        .iter()
        .any(|a| f.line <= a.line && a.line <= f.end_line)
    {
        return true;
    }
    for fact in &scan.facts {
        if fact.kind == FactKind::Import
            && !is_test_file(&fact.dst)
            && effective_purity(&fact.dst, manifests, false) == "off"
        {
            let base = crate::model::basename(&fact.dst)
                .strip_suffix(".py")
                .unwrap_or(crate::model::basename(&fact.dst));
            if f.names_loaded.iter().any(|n| n == base)
                || fact.names.iter().any(|s| f.names_loaded.contains(s))
            {
                return true;
            }
        }
    }
    false
}

pub fn python_rules(
    modules: &PythonModules<'_>,
    scans: &BTreeMap<String, FileScan>,
    judged: &[&FileScan],
    manifests: &BTreeMap<String, Manifest>,
    policy: &Policy,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let root_roles = manifests.get("").map(|m| &m.roles);

    // 1. entropy_diagnostics
    for scan in judged {
        if scan.language != crate::model::Language::Python {
            continue;
        }
        let Some(ref py) = scan.python else {
            continue;
        };
        if py.entropy.is_empty() || !in_ambient_scope(&scan.path, manifests) {
            continue;
        }
        let mode = effective_purity(&scan.path, manifests, false);
        let owner = parent_of(&scan.path);
        for site in &py.entropy {
            let is_wrap = site.what.starts_with("interval-wrapper");
            let msg = if is_wrap {
                format!(
                    "`{}` wraps an interval clock that nothing injects",
                    site.what.split_whitespace().last().unwrap_or("")
                )
            } else {
                let (reading, ctx) = site.what.split_once(" in ").unwrap_or((&site.what, ""));
                format!("`{reading}` is spent as identity or randomness ({ctx})")
            };
            let hints = if is_wrap {
                vec![
                    "why: a private function that is only `return time.monotonic()` hides the clock read from the rule on functions that wait and is a seam only a patch can reach; the module never hands it on, so nothing can inject the clock".to_string(),
                    "instead: take the clock as a required `Timers` parameter (or `now: float`) from the root, and delete the wrapper; one the module passes on as a default or an argument is an injection point".to_string(),
                    "see: meizel/docs/checker/fake-entropy.md".to_string(),
                ]
            } else {
                vec![
                    "why: a monotonic or perf-counter reading, an object address and a process-local counter are not entropy: two processes started together draw the same value, a restart repeats it and an address is reused; and because they are neither the wall clock nor a random call they hide a read of randomness from `ambient-read`".to_string(),
                    "instead: entropy has one carrier, the process's `random.Random`: pass it down from the composition root and mint identifiers with `new_uuid(rng)`; keep an interval clock for durations (`end - start`); a module's clock is a required `Timers` parameter, not a private wrapper".to_string(),
                    "see: meizel/docs/checker/fake-entropy.md".to_string(),
                ]
            };
            found.push(Diagnostic {
                path: scan.path.clone(),
                line: site.line,
                code: Code::FakeEntropy,
                message: msg,
                hints,
                debt: purity_debt(owner, &scan.path, &site.what, &mode),
            });
        }
    }

    // 2. type_checking_diagnostics
    let packages: Vec<String> = root_roles
        .map(|r| {
            select_packages(
                r,
                &["application", "standalone", "tooling", "templates", "tests"],
            )
        })
        .unwrap_or_default();
    let tc_allowed = policy.reasons("type-checking", "files");
    for scan in judged {
        let Some(ref py) = scan.python else {
            continue;
        };
        if py.type_checking.is_empty() || tc_allowed.contains_key(&scan.path) {
            continue;
        }
        let in_scope = scan.path == "conftest.py"
            || (scan.path.ends_with(".py")
                && !crate::model::basename(&scan.path).starts_with("test_")
                && packages
                    .iter()
                    .any(|p| p == crate::model::first_component(&scan.path)));
        if in_scope {
            for &line in &py.type_checking {
                found.push(Diagnostic::plain(
                    &scan.path,
                    line,
                    Code::TypeChecking,
                    type_checking_message(),
                ));
            }
        }
    }

    // 3. impure_fixture_diagnostics
    let pure_third_party: FxHashSet<String> = policy
        .names("purity", "pure-third-party")
        .into_iter()
        .collect();
    let mut external_impure: FxHashSet<String> = DEFAULT_IMPURE_FIXTURES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for x in policy.names("purity", "impure-fixtures") {
        external_impure.insert(x);
    }
    let idx = build_fixture_index(modules, scans);
    let mut all_fixtures: FxHashMap<(String, String), &FixtureFunction> = FxHashMap::default();
    let mut impure: FxHashSet<(String, String)> = FxHashSet::default();
    for (path, scan) in scans {
        let Some(ref py) = scan.python else {
            continue;
        };
        if !(is_test_file(path) || path.contains("fixture") || path.ends_with("conftest.py")) {
            continue;
        }
        let mut helper_impure: FxHashSet<String> = py
            .fixtures
            .helpers
            .iter()
            .filter(|h| fn_direct_impure(h, scan, modules, manifests, &pure_third_party))
            .map(|h| h.name.clone())
            .collect();
        let mut changed = true;
        while changed {
            changed = false;
            for h in &py.fixtures.helpers {
                if !helper_impure.contains(&h.name)
                    && h.local_calls.iter().any(|c| helper_impure.contains(c))
                {
                    helper_impure.insert(h.name.clone());
                    changed = true;
                }
            }
        }
        for f in &py.fixtures.functions {
            if let Some(ref reg) = f.registered {
                let key = (path.clone(), reg.clone());
                all_fixtures.insert(key.clone(), f);
                if fn_direct_impure(f, scan, modules, manifests, &pure_third_party)
                    || f.local_calls.iter().any(|c| helper_impure.contains(c))
                {
                    impure.insert(key);
                }
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for ((path, name), f) in &all_fixtures {
            if impure.contains(&(path.clone(), name.clone())) {
                continue;
            }
            if f.requests.iter().any(|r| {
                external_impure.contains(r)
                    || idx
                        .candidates(r, path)
                        .into_iter()
                        .any(|c| impure.contains(&(c, r.clone())))
            }) {
                impure.insert((path.clone(), name.clone()));
                changed = true;
            }
        }
    }
    for scan in judged {
        if !is_test_file(&scan.path) {
            continue;
        }
        let Some(ref py) = scan.python else {
            continue;
        };
        let mode = test_purity_mode(scan, manifests);
        if mode == "off" {
            continue;
        }
        let owner = parent_of(&scan.path);
        for req in &py.fixtures.requests {
            let is_imp = external_impure.contains(&req.name)
                || idx
                    .candidates(&req.name, &scan.path)
                    .into_iter()
                    .any(|c| impure.contains(&(c, req.name.clone())));
            if is_imp {
                found.push(Diagnostic {
                    path: scan.path.clone(),
                    line: req.line,
                    code: Code::ImpureTestFixture,
                    message: format!("test of strict modules requests impure fixture `{}`", req.name),
                    hints: vec![
                        "pass pure values or fakes directly instead of requesting heavy I/O fixtures or monkeypatch".to_string(),
                    ],
                    debt: purity_debt(owner, &scan.path, &format!("fixture {}", req.name), &mode),
                });
            }
        }
    }
    let _ = module_name_of_file;
    found
}
