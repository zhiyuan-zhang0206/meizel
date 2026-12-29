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

pub fn source_packages(declared: &BTreeMap<String, Vec<String>>, builtins: &[&str]) -> Vec<String> {
    let roles: Vec<&str> = builtins
        .iter()
        .copied()
        .chain(
            declared
                .keys()
                .map(String::as_str)
                .filter(|role| !ROLE_NAMES.contains(role)),
        )
        .collect();
    select_packages(declared, &roles)
}

fn select_packages_checked(
    declared: &BTreeMap<String, Vec<String>>,
    role_names: &[&str],
) -> Result<Vec<String>, String> {
    let unknown: Vec<&str> = role_names
        .iter()
        .copied()
        .filter(|name| !ROLE_NAMES.contains(name) && !declared.contains_key(*name))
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
    is_test_path(path) || path.rsplit('/').next() == Some("conftest.py")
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
            let (policy, _) = load_policy(universe);
            let dirs = if policy
                .enabled_languages()?
                .iter()
                .any(|lang| lang == "python")
            {
                crate::py_resolve::PythonModules::build(universe)?
                    .standalone_projects
                    .into_iter()
                    .map(|project| project.directory)
                    .collect()
            } else {
                Vec::new()
            };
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
