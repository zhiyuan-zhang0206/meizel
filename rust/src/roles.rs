use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use rayon::prelude::*;
use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr};
use ruff_python_parser::parse_module;
use ruff_source_file::LineIndex;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::model::{Code, Diagnostic, format_py_list, is_test_path, py_repr};
use crate::policy::load_policy;
use crate::tables::tables;
use crate::universe::{MANIFEST, Universe};

pub const ROLE_NAMES: &[&str] = &[
    "application",
    "standalone",
    "templates",
    "examples",
    "tooling",
    "tests",
    "frontend",
];
const MARKER: &str = "meizel:roles";
const TEXT_SUFFIXES: &[&str] = &[".py", ".toml", ".yaml", ".yml", ".sh"];
const MIN_ROLE_SIZE: usize = 3;

pub type RoleCheck = (BTreeMap<String, Vec<String>>, Vec<(String, String)>);

pub fn check_table(table: &toml::Value) -> RoleCheck {
    let Some(tbl) = table.as_table() else {
        return (
            BTreeMap::new(),
            vec![("roles".to_string(), "[roles] must be a table".to_string())],
        );
    };
    let mut found = BTreeMap::new();
    let mut problems = Vec::new();
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for (role, value) in tbl {
        if !ROLE_NAMES.contains(&role.as_str()) {
            problems.push((
                role.clone(),
                format!(
                    "unknown role {}; the roles are {}",
                    py_repr(role),
                    ROLE_NAMES.join(", ")
                ),
            ));
            continue;
        }
        let Some(arr) = value.as_array() else {
            problems.push((
                role.clone(),
                format!("role {} must be a list of strings", py_repr(role)),
            ));
            continue;
        };
        if !arr.iter().all(|v| v.is_str()) {
            problems.push((
                role.clone(),
                format!("role {} must be a list of strings", py_repr(role)),
            ));
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut deduped = Vec::new();
        for item in arr {
            let name = item.as_str().unwrap().to_string();
            if let Some(prev) = owner.get(&name) {
                problems.push((
                    role.clone(),
                    format!(
                        "{} is in role {} and in {}",
                        py_repr(&name),
                        py_repr(prev),
                        py_repr(role)
                    ),
                ));
            } else {
                owner.insert(name.clone(), role.clone());
            }
            if seen.insert(name.clone()) {
                deduped.push(name);
            }
        }
        found.insert(role.clone(), deduped);
    }
    (found, problems)
}

pub fn select_packages(
    declared: &BTreeMap<String, Vec<String>>,
    role_names: &[&str],
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for role in role_names {
        if let Some(members) = declared.get(*role) {
            for m in members {
                if seen.insert(m.clone()) {
                    out.push(m.clone());
                }
            }
        }
    }
    out
}

fn select_packages_checked(
    declared: &BTreeMap<String, Vec<String>>,
    role_names: &[&str],
) -> Result<Vec<String>, String> {
    let unknown: Vec<&str> = role_names
        .iter()
        .copied()
        .filter(|name| !ROLE_NAMES.contains(name))
        .collect();
    if !unknown.is_empty() {
        return Err(format!(
            "unknown role(s) {}; the roles are {}",
            format_py_list(&unknown),
            ROLE_NAMES.join(", ")
        ));
    }
    Ok(select_packages(declared, role_names))
}

#[derive(Debug, Clone)]
struct Region {
    path: String,
    begin: usize,
    end: usize,
    indent: String,
    format: String,
    roles: Vec<String>,
}

impl Region {
    fn render(&self, declared: &BTreeMap<String, Vec<String>>) -> Result<Vec<String>, String> {
        let role_refs: Vec<&str> = self.roles.iter().map(|s| s.as_str()).collect();
        let names = select_packages_checked(declared, &role_refs)?;
        match self.format.as_str() {
            "names" => Ok(names
                .iter()
                .map(|n| format!("{}\"{n}\",", self.indent))
                .collect()),
            "testpaths" => {
                let test_pkgs = select_packages(declared, &["tests"]);
                Ok(names
                    .iter()
                    .map(|n| {
                        if test_pkgs.contains(n) {
                            format!("{}\"{n}\",", self.indent)
                        } else {
                            format!("{}\"{n}/**/tests\",", self.indent)
                        }
                    })
                    .collect())
            }
            "dirs" => Ok(names
                .iter()
                .map(|n| format!("{}{n}/", self.indent))
                .collect()),
            "regex-names" => {
                let joined = if names.is_empty() {
                    "(?!)".to_string()
                } else {
                    names.join("|")
                };
                Ok(vec![format!("{}{joined}", self.indent)])
            }
            other => Err(format!(
                "{}:{}: unknown generated format {}",
                self.path,
                self.begin,
                py_repr(other)
            )),
        }
    }
}

fn outside_rule(path: &str) -> bool {
    path.starts_with("meizel/")
        || path.starts_with("docs/")
        || is_test_path(path)
        || path.rsplit('/').next() == Some("conftest.py")
}

fn first_token(text: &str) -> &str {
    text.split(['/', '.', '*', '\\']).next().unwrap_or("")
}

fn covered_roles(strings: &[String], declared: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let names: FxHashSet<&str> = strings
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| first_token(s))
        .collect();
    let mut out = Vec::new();
    for (role, members) in declared {
        if members.len() >= MIN_ROLE_SIZE && members.iter().all(|m| names.contains(m.as_str())) {
            out.push(role.clone());
        }
    }
    out
}

fn copy_message(role: &str) -> String {
    format!(
        "lists every top-level package of role {}; read it with `python -m meizel roles list {role}` or generate it (see meizel/contracts/enumerations.py)",
        py_repr(role)
    )
}

struct PyListFinder<'a> {
    path: &'a str,
    declared: &'a BTreeMap<String, Vec<String>>,
    spans: &'a [(usize, usize)],
    line_index: &'a LineIndex,
    found: Vec<Diagnostic>,
}

impl<'a> PyListFinder<'a> {
    fn check_elts(
        &mut self,
        elts: &[ast::Expr],
        start: ruff_text_size::TextSize,
        end: ruff_text_size::TextSize,
    ) {
        let mut strings = Vec::new();
        for e in elts {
            if let ast::Expr::StringLiteral(sl) = e {
                strings.push(sl.value.to_str().to_string());
            }
        }
        if strings.len() < MIN_ROLE_SIZE {
            return;
        }
        let line = self.line_index.line_index(start).get();
        let end_line = self.line_index.line_index(end).get();
        if self.spans.iter().any(|&(b, f)| line <= b && f <= end_line) {
            return;
        }
        for role in covered_roles(&strings, self.declared) {
            self.found.push(Diagnostic::plain(
                self.path,
                line,
                Code::ManifestRoles,
                copy_message(&role),
            ));
        }
    }
}

impl<'a> Visitor<'a> for PyListFinder<'a> {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        match expr {
            ast::Expr::Tuple(t) => self.check_elts(&t.elts, t.range.start(), t.range.end()),
            ast::Expr::List(l) => self.check_elts(&l.elts, l.range.start(), l.range.end()),
            ast::Expr::Set(s) => self.check_elts(&s.elts, s.range.start(), s.range.end()),
            _ => {}
        }
        walk_expr(self, expr);
    }
}

fn scan_py_copies(
    path: &str,
    text: &str,
    declared: &BTreeMap<String, Vec<String>>,
    spans: &[(usize, usize)],
) -> Vec<Diagnostic> {
    let Ok(parsed) = parse_module(text) else {
        return Vec::new();
    };
    let line_index = LineIndex::from_source_text(text);
    let mut finder = PyListFinder {
        path,
        declared,
        spans,
        line_index: &line_index,
        found: Vec::new(),
    };
    for stmt in parsed.suite() {
        finder.visit_stmt(stmt);
    }
    finder.found
}

fn collect_toml_arrays(value: &toml::Value, trail: &str, out: &mut Vec<(String, Vec<String>)>) {
    match value {
        toml::Value::Table(tbl) => {
            for (k, v) in tbl {
                let next = if trail.is_empty() {
                    k.clone()
                } else {
                    format!("{trail}.{k}")
                };
                collect_toml_arrays(v, &next, out);
            }
        }
        toml::Value::Array(arr) => {
            let strings: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            if !strings.is_empty() {
                out.push((trail.to_string(), strings));
            }
            for child in arr {
                collect_toml_arrays(child, trail, out);
            }
        }
        _ => {}
    }
}

fn scan_toml_copies(
    path: &str,
    text: &str,
    declared: &BTreeMap<String, Vec<String>>,
    spans: &[(usize, usize)],
) -> Vec<Diagnostic> {
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    for &(begin, end) in spans {
        for idx in begin..end.saturating_sub(1).min(lines.len()) {
            lines[idx].clear();
        }
    }
    let joined = lines.join("\n");
    let Ok(doc) = toml::from_str::<toml::Value>(&joined) else {
        return Vec::new();
    };
    let mut arrays = Vec::new();
    collect_toml_arrays(&doc, "", &mut arrays);
    let mut found = Vec::new();
    for (trail, strings) in arrays {
        let key = trail.rsplit('.').next().unwrap_or(&trail);
        let line = lines
            .iter()
            .enumerate()
            .find(|(_, l)| {
                let t = l.trim_start();
                for p in [format!("\"{key}\""), format!("'{key}'"), key.to_string()] {
                    if let Some(rest) = t.strip_prefix(&p)
                        && rest.trim_start().starts_with('=')
                    {
                        return true;
                    }
                }
                false
            })
            .map(|(i, _)| i + 1)
            .unwrap_or(1);
        for role in covered_roles(&strings, declared) {
            found.push(Diagnostic::plain(
                path,
                line,
                Code::ManifestRoles,
                copy_message(&role),
            ));
        }
    }
    found
}

fn region_regexes() -> (Regex, Regex) {
    let begin_re = Regex::new(&format!(
        r"^(?P<indent>\s*)#\s*{MARKER}\s+BEGIN\s+(?P<format>\S+)\s+(?P<roles>.+?)\s*$"
    ))
    .unwrap();
    let end_re = Regex::new(&format!(r"^\s*#\s*{MARKER}\s+END\s*$")).unwrap();
    (begin_re, end_re)
}

fn parse_regions_in_text(
    path: &str,
    text: &str,
    begin_re: &Regex,
    end_re: &Regex,
) -> Result<Vec<Region>, String> {
    let mut regions = Vec::new();
    let mut open: Option<(usize, String, String, Vec<String>)> = None;
    for (idx, line) in text.lines().enumerate() {
        let num = idx + 1;
        if let Some(caps) = begin_re.captures(line) {
            if let Some((start, _, _, _)) = open {
                return Err(format!(
                    "{path}:{num}: a region begins inside the one at {start}"
                ));
            }
            open = Some((
                num,
                caps["indent"].to_string(),
                caps["format"].to_string(),
                caps["roles"]
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect(),
            ));
        } else if end_re.is_match(line) {
            let Some((start, indent, format, roles)) = open.take() else {
                return Err(format!("{path}:{num}: END without BEGIN"));
            };
            regions.push(Region {
                path: path.to_string(),
                begin: start,
                end: num,
                indent,
                format,
                roles,
            });
        }
    }
    if let Some((start, _, _, _)) = open {
        return Err(format!("{path}:{start}: BEGIN without END"));
    }
    Ok(regions)
}

pub fn check_roles(
    universe: &Universe,
    declared: &BTreeMap<String, Vec<String>>,
    changed: Option<&FxHashSet<String>>,
    py_texts: &FxHashMap<String, String>,
) -> Result<Vec<Diagnostic>, String> {
    let (begin_re, end_re) = region_regexes();

    let eligible: Vec<&Vec<String>> = declared
        .values()
        .filter(|m| m.len() >= MIN_ROLE_SIZE)
        .collect();
    let anchors: Vec<String> = {
        let mut s = BTreeSet::new();
        for m in &eligible {
            if let Some(longest) = m.iter().max_by_key(|x| x.len()) {
                s.insert(longest.clone());
            }
        }
        s.into_iter().collect()
    };

    // Single parallel read of candidate files for both marker regions and copy checks!
    let text_files: Vec<&String> = universe
        .files_sorted
        .iter()
        .filter(|p| TEXT_SUFFIXES.iter().any(|s| p.ends_with(s)))
        .collect();

    struct FileHit {
        path: String,
        text: String,
        has_marker: bool,
        has_anchor: bool,
    }

    let hits: Vec<FileHit> = text_files
        .par_iter()
        .filter_map(|p| {
            let owned;
            let text_ref: &str = if let Some(cached) = py_texts.get(p.as_str()) {
                cached.as_str()
            } else {
                owned = universe.load_text(p).ok()?;
                owned.as_str()
            };
            let has_marker = text_ref.contains(MARKER);
            let is_copy_cand = (p.ends_with(".py") || p.ends_with(".toml"))
                && !outside_rule(p)
                && p.as_str() != "meizel.toml";
            let has_anchor = is_copy_cand
                && ((changed.is_some_and(|c| c.contains(p.as_str())))
                    || anchors.iter().any(|a| text_ref.contains(a.as_str())));
            if has_marker || has_anchor {
                Some(FileHit {
                    path: (*p).clone(),
                    text: text_ref.to_string(),
                    has_marker,
                    has_anchor,
                })
            } else {
                None
            }
        })
        .collect();

    let mut regions = Vec::new();
    let mut texts_by_path: FxHashMap<String, String> = FxHashMap::default();
    for h in &hits {
        if !h.has_marker {
            continue;
        }
        texts_by_path.insert(h.path.clone(), h.text.clone());
        regions.extend(parse_regions_in_text(&h.path, &h.text, &begin_re, &end_re)?);
    }

    if declared.is_empty() && regions.is_empty() {
        return Ok(Vec::new());
    }

    let mut spans: FxHashMap<String, Vec<(usize, usize)>> = FxHashMap::default();
    let mut found = Vec::new();
    for region in &regions {
        spans
            .entry(region.path.clone())
            .or_default()
            .push((region.begin, region.end));
        let lines: Vec<&str> = texts_by_path[&region.path].lines().collect();
        let slice: Vec<String> = lines
            .get(region.begin..region.end.saturating_sub(1))
            .unwrap_or(&[])
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let rendered = region.render(declared)?;
        if slice != rendered {
            found.push(Diagnostic::plain(
                &region.path,
                region.begin,
                Code::ManifestRoles,
                format!(
                    "generated {} region is stale; run `python -m meizel roles write`",
                    region.format
                ),
            ));
        }
    }
    if !regions.is_empty() && declared.is_empty() {
        found.push(Diagnostic::plain(
            "meizel.toml",
            1,
            Code::ManifestRoles,
            "generated role regions require a root [roles] declaration",
        ));
    }

    let copy_diags: Vec<Diagnostic> = hits
        .par_iter()
        .filter(|h| h.has_anchor)
        .flat_map(|h| {
            if !eligible
                .iter()
                .any(|members| members.iter().all(|pkg| h.text.contains(pkg.as_str())))
            {
                return Vec::new();
            }
            let file_spans = spans.get(&h.path).map(|v| v.as_slice()).unwrap_or(&[]);
            if h.path.ends_with(".py") {
                scan_py_copies(&h.path, &h.text, declared, file_spans)
            } else {
                scan_toml_copies(&h.path, &h.text, declared, file_spans)
            }
        })
        .collect();
    found.extend(copy_diags);
    found.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.message.cmp(&b.message))
    });
    Ok(found)
}

pub(crate) fn read_roles(universe: &Universe) -> Result<BTreeMap<String, Vec<String>>, String> {
    let label = universe.root.join(MANIFEST).display().to_string();
    let text = universe
        .load_text(MANIFEST)
        .map_err(|e| format!("{label}: cannot read the roles: {e}"))?;
    let doc: toml::Value =
        toml::from_str(&text).map_err(|e| format!("{label}: cannot read the roles: {e}"))?;
    let Some(tbl) = doc.as_table() else {
        return Err(format!("{label}: has no [roles] table"));
    };
    let Some(roles_val) = tbl.get("roles") else {
        return Err(format!("{label}: has no [roles] table"));
    };
    let (found, problems) = check_table(roles_val);
    if !problems.is_empty() {
        let detail = problems
            .iter()
            .map(|(_, msg)| msg.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!("{label}: invalid [roles]: {detail}"));
    }
    Ok(found)
}

fn write_regions(
    universe: &Universe,
    declared: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, String> {
    let (begin_re, end_re) = region_regexes();
    let candidates = universe.grep_files(MARKER, TEXT_SUFFIXES);
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    let mut by_path: BTreeMap<String, Vec<Region>> = BTreeMap::new();
    for path in candidates {
        let text = universe
            .load_text(&path)
            .map_err(|e| format!("{path}: cannot read: {e}"))?;
        let regions = parse_regions_in_text(&path, &text, &begin_re, &end_re)?;
        if !regions.is_empty() {
            by_path.insert(path.clone(), regions);
            texts.insert(path, text);
        }
    }
    let mut writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut changed: Vec<String> = Vec::new();
    for (path, mut items) in by_path {
        let text = &texts[&path];
        let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.begin));
        for region in &items {
            let rendered = region.render(declared)?;
            let start = region.begin.min(lines.len());
            let stop = region.end.saturating_sub(1).max(start).min(lines.len());
            lines.splice(start..stop, rendered);
        }
        let mut updated = lines.join("\n");
        if text.ends_with('\n') {
            updated.push('\n');
        }
        if updated != *text {
            writes.insert(universe.root.join(&path), updated);
            changed.push(path);
        }
    }
    universe
        .apply_writes(&writes, &[])
        .map_err(|e| format!("cannot write generated role regions: {e}"))?;
    Ok(changed)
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

fn validate_relative_dir(project: &str, value: &str) -> Result<String, String> {
    if !is_valid_relative_posix(value)
        || value
            .bytes()
            .any(|b| matches!(b, b'*' | b'?' | b'[' | b']' | b'\\'))
    {
        return Err(format!(
            "{project}: standalone checks require relative directory paths"
        ));
    }
    Ok(value.to_string())
}

fn standalone_project_dirs(universe: &Universe) -> Result<Vec<String>, String> {
    let (policy, _) = load_policy(universe);
    let enabled = policy.enabled_languages()?;
    if !enabled.iter().any(|lang| lang == "python") {
        return Ok(Vec::new());
    }
    let root_text = universe.load_text(MANIFEST).unwrap_or_default();
    let roots: Vec<String> = toml::from_str::<toml::Value>(&root_text)
        .ok()
        .and_then(|doc| {
            is_str_list(doc.get("roles").and_then(|v| v.get("standalone")))
                .map(|v| v.into_iter().map(|s| s.to_string()).collect())
        })
        .unwrap_or_default();

    let mut projects: Vec<String> = universe
        .files_sorted
        .iter()
        .filter(|p| {
            p.ends_with("/pyproject.toml") && roots.iter().any(|r| p.starts_with(&format!("{r}/")))
        })
        .filter_map(|p| p.strip_suffix("/pyproject.toml").map(|s| s.to_string()))
        .collect();
    projects.sort();
    projects.dedup();

    for root in &roots {
        let prefix = format!("{root}/");
        if !projects.iter().any(|p| p == root || p.starts_with(&prefix)) {
            return Err(format!(
                "{root}: standalone source has no explicit project metadata"
            ));
        }
    }
    for project in &projects {
        if projects
            .iter()
            .any(|other| other != project && project.starts_with(&format!("{other}/")))
        {
            return Err(format!(
                "{project}: nested standalone project ownership is ambiguous"
            ));
        }
    }
    for path in &universe.files_sorted {
        if path.ends_with(".py")
            && roots.iter().any(|r| path.starts_with(&format!("{r}/")))
            && !projects.iter().any(|p| path.starts_with(&format!("{p}/")))
        {
            return Err(format!("{path}: standalone source has no owning project"));
        }
    }

    let top_names: FxHashSet<String> = universe
        .files_sorted
        .iter()
        .map(|p| {
            let head = p.split('/').next().unwrap_or(p);
            head.strip_suffix(".py").unwrap_or(head).to_string()
        })
        .collect();
    let stdlib = &tables().stdlib_modules;
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();

    for project in &projects {
        let ppath = format!("{project}/pyproject.toml");
        let text = universe
            .load_text(&ppath)
            .map_err(|e| format!("{ppath}: {e}"))?;
        let doc: toml::Value = toml::from_str(&text)
            .map_err(|e| format!("{ppath}: invalid standalone project metadata: {e}"))?;

        if doc
            .get("build-system")
            .and_then(|v| v.get("build-backend"))
            .and_then(|v| v.as_str())
            != Some("hatchling.build")
        {
            return Err(format!(
                "{ppath}: standalone source requires explicit Hatch wheel.packages"
            ));
        }
        let build = doc
            .get("tool")
            .and_then(|v| v.get("hatch"))
            .and_then(|v| v.get("build"));
        let wheel = build
            .and_then(|v| v.get("targets"))
            .and_then(|v| v.get("wheel"));
        for opts in [build, wheel].into_iter().flatten() {
            if let Some(tbl) = opts.as_table()
                && ["sources", "force-include", "only-include"]
                    .iter()
                    .any(|k| tbl.contains_key(*k))
            {
                return Err(format!(
                    "{ppath}: standalone wheel source rewrites are unsupported"
                ));
            }
        }
        let packages: Vec<String> = match is_str_list(wheel.and_then(|v| v.get("packages"))) {
            Some(list) if !list.is_empty() => list.into_iter().map(|s| s.to_string()).collect(),
            _ => {
                return Err(format!(
                    "{ppath}: standalone source requires nonempty Hatch wheel.packages"
                ));
            }
        };

        for pkg in &packages {
            let name = pkg.rsplit('/').next().unwrap_or(pkg);
            if !is_valid_relative_posix(pkg) || !is_valid_py_ident(name) {
                return Err(format!(
                    "{ppath}: invalid wheel package path {}",
                    py_repr(pkg)
                ));
            }
            if stdlib.contains(name) {
                return Err(format!(
                    "{project}: native package alias {} collides with the standard library",
                    py_repr(name)
                ));
            }
            let phys = format!("{project}/{pkg}/");
            if !universe
                .files_sorted
                .iter()
                .any(|f| f.starts_with(&phys) && f.ends_with(".py"))
            {
                return Err(format!(
                    "{ppath}: wheel package {} has no Python source",
                    py_repr(pkg)
                ));
            }
            if top_names.contains(name) || aliases.contains_key(name) {
                return Err(format!(
                    "{project}: native package alias {} collides with another owner",
                    py_repr(name)
                ));
            }
            aliases.insert(name.to_string(), format!("{project}/{pkg}"));
        }

        let extras = doc
            .get("project")
            .and_then(|v| v.get("optional-dependencies"))
            .and_then(|v| v.as_table());
        let checker = doc.get("tool").and_then(|v| v.get("basedpyright"));
        let strict = checker
            .and_then(|v| v.get("typeCheckingMode"))
            .and_then(|v| v.as_str())
            == Some("strict");
        let valid_ci = universe.files.contains(&format!("{project}/uv.lock"))
            && extras.is_some_and(|tbl| is_str_list(tbl.get("cpu")).is_some())
            && strict;
        if !valid_ci {
            return Err(format!(
                "{project}: standalone CI ownership requires uv.lock, explicit cpu extra, strict basedpyright and pytest testpaths"
            ));
        }

        let raw_tests = is_str_list(
            doc.get("tool")
                .and_then(|v| v.get("pytest"))
                .and_then(|v| v.get("ini_options"))
                .and_then(|v| v.get("testpaths")),
        );
        let raw_includes = is_str_list(checker.and_then(|v| v.get("include")));
        let (Some(raw_tests), Some(raw_includes)) = (raw_tests, raw_includes) else {
            return Err(format!(
                "{project}: standalone checks require explicit include and testpaths"
            ));
        };
        if raw_tests.is_empty() || raw_includes.is_empty() {
            return Err(format!(
                "{project}: standalone checks require explicit include and testpaths"
            ));
        }
        let selected: Vec<String> = raw_includes
            .iter()
            .map(|item| validate_relative_dir(project, item))
            .collect::<Result<_, _>>()?;
        let tests: Vec<String> = raw_tests
            .iter()
            .map(|item| validate_relative_dir(project, item))
            .collect::<Result<_, _>>()?;
        for target in packages.iter().chain(tests.iter()) {
            if !selected
                .iter()
                .any(|item| target == item || target.starts_with(&format!("{item}/")))
            {
                return Err(format!(
                    "{project}: strict typing does not include {}",
                    py_repr(target)
                ));
            }
        }
        let proj_prefix = format!("{project}/");
        for path in &universe.files_sorted {
            if let Some(local) = path.strip_prefix(&proj_prefix)
                && local.ends_with(".py")
                && !selected
                    .iter()
                    .any(|item| local.starts_with(&format!("{item}/")))
            {
                return Err(format!(
                    "{project}: strict typing does not include source {}",
                    py_repr(local)
                ));
            }
        }
        for target in &tests {
            let prefix = format!("{project}/{target}/");
            if !universe
                .files_sorted
                .iter()
                .any(|name| name.starts_with(&prefix) && name.ends_with(".py"))
            {
                return Err(format!(
                    "{project}: pytest testpath {} has no Python source",
                    py_repr(target)
                ));
            }
        }
        if let Some(tbl) = checker.and_then(|v| v.as_table())
            && (tbl.contains_key("exclude") || tbl.contains_key("ignore"))
        {
            return Err(format!(
                "{project}: standalone typing exclusions are unsupported"
            ));
        }
    }
    Ok(projects)
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel roles {list,projects,check,write}`.
pub fn run_roles_cmd(
    universe: &Universe,
    mode: &str,
    role_names: &[String],
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let declared = read_roles(universe)?;
    match mode {
        "list" => {
            let refs: Vec<&str> = role_names.iter().map(|s| s.as_str()).collect();
            let names = select_packages_checked(&declared, &refs)?;
            Ok((0, names, Vec::new()))
        }
        "projects" => {
            let dirs = standalone_project_dirs(universe)?;
            Ok((0, dirs, Vec::new()))
        }
        "write" => {
            let changed = write_regions(universe, &declared)?;
            let stdout = changed
                .into_iter()
                .map(|path| format!("meizel: regenerated {path}"))
                .collect();
            Ok((0, stdout, Vec::new()))
        }
        "check" => {
            let empty_texts = FxHashMap::default();
            let problems = check_roles(universe, &declared, None, &empty_texts)?;
            let stdout: Vec<String> = problems.iter().map(|p| p.render()).collect();
            if !problems.is_empty() {
                let stderr = vec![format!("meizel: {} role problems", problems.len())];
                Ok((1, stdout, stderr))
            } else {
                Ok((0, vec!["meizel: roles ok".to_string()], Vec::new()))
            }
        }
        other => Err(format!("unknown roles mode: {other}")),
    }
}
