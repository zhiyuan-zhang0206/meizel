use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Code, Diagnostic, OS_KINDS, format_py_list, py_repr};

pub const POLICY: &str = "meizel.policy.toml";
pub const CHECKER_TABLES: &[&str] = &["external", "dynamic-attrs", "loads", "default-arguments"];
pub const SECTIONS_TABLE: &str = "sections";
pub const ANY_SECTION: &str = "*";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Reasons,
    Readers,
    Names,
    ContractEdges,
}

fn builtin_rule_sections(rule: &str) -> Option<BTreeMap<String, Shape>> {
    let mut m = BTreeMap::new();
    match rule {
        "ambient" => return Some(m),
        "ambient-readers" => {
            for k in OS_KINDS {
                m.insert((*k).to_string(), Shape::Readers);
            }
            return Some(m);
        }
        "python-commands" => {
            m.insert("argv-wrappers".to_string(), Shape::Names);
        }
        "type-checking" => {
            m.insert("files".to_string(), Shape::Reasons);
        }
        "approved-patches" => {
            m.insert("files".to_string(), Shape::Reasons);
            m.insert("max-files".to_string(), Shape::Names);
        }
        "injected-calls" => {
            m.insert("sites".to_string(), Shape::Reasons);
            m.insert("max-sites".to_string(), Shape::Names);
        }
        "purity" => {
            for s in [
                "impure-imports",
                "pure-third-party",
                "impure-calls",
                "impure-fixtures",
                "max-uses",
                "max-exports",
                "max-public-symbols",
                "max-params",
                "max-attr-hops",
            ] {
                m.insert(s.to_string(), Shape::Names);
            }
        }
        "public-surface" => {
            m.insert("names".to_string(), Shape::Names);
        }
        "lint" => {
            m.insert("tooling".to_string(), Shape::Names);
        }
        "languages" => {
            m.insert("enabled".to_string(), Shape::Names);
        }
        "test-graph" => {
            m.insert("contract-edges".into(), Shape::ContractEdges);
            for s in [
                "native-fixtures",
                "native-markers",
                "native-modules",
                "guarded-globals",
                "native-paths",
                "pytester-native-tokens",
                "tree-scan-pins",
                "global-files",
                "global-prefixes",
                "frontend-prefixes",
                "excluded-prefixes",
                "doc-dirs",
                "doc-excluded-roots",
                "doc-excluded-names",
            ] {
                m.insert(s.to_string(), Shape::Names);
            }
        }
        "test-cache" => {
            m.insert("env".to_string(), Shape::Names);
            m.insert("uncacheable-markers".to_string(), Shape::Names);
            m.insert("unknown-external".into(), Shape::Names);
            m.insert("external-effects".into(), Shape::Reasons);
        }
        "typescript" => {
            for s in [
                "scopes",
                "import-sources",
                "aliases",
                "extensions",
                "impure-calls",
                "impure-hooks",
                "inlined-env-roots",
                "package-dir",
                "toolchain-dir",
            ] {
                m.insert(s.to_string(), Shape::Names);
            }
        }
        "comments" => {
            for s in [
                "mode",
                "baseline",
                "link-prefix",
                "inline-directives",
                "allow-fixture-docstrings",
                "docstring-marker-symbols",
                "docstring-paths",
                "exclude-paths",
            ] {
                m.insert(s.to_string(), Shape::Names);
            }
        }
        _ => return None,
    }
    Some(m)
}

const BUILTIN_RULES: &[&str] = &[
    "ambient",
    "ambient-readers",
    "python-commands",
    "type-checking",
    "approved-patches",
    "injected-calls",
    "purity",
    "public-surface",
    "lint",
    "languages",
    "test-graph",
    "test-cache",
    "typescript",
    "comments",
];

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub contract_edges: Vec<ContractEdge>,
    pub external: BTreeMap<String, String>,
    pub dynamic_attrs: BTreeMap<String, String>,
    pub loads: BTreeMap<String, Vec<String>>,
    pub listed: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub named: BTreeMap<(String, String), Vec<String>>,
    pub unless: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub lines: Vec<String>,
    pub state_kinds: Vec<String>,
}

impl Policy {
    pub fn reader_kinds(&self) -> Vec<String> {
        let mut out: Vec<String> = OS_KINDS.iter().map(|s| (*s).to_string()).collect();
        for k in &self.state_kinds {
            out.push(k.clone());
        }
        out
    }

    pub fn reasons(&self, rule: &str, section: &str) -> BTreeMap<String, String> {
        self.listed
            .get(&(rule.to_string(), section.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn names(&self, rule: &str, section: &str) -> Vec<String> {
        self.named
            .get(&(rule.to_string(), section.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn unless_for(&self, rule: &str, section: &str) -> BTreeMap<String, String> {
        self.unless
            .get(&(rule.to_string(), section.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn line_of(&self, name: &str, table: Option<&str>) -> usize {
        let quoted = format!("\"{name}\"");
        let mut inside = table.is_none();
        for (idx, text) in self.lines.iter().enumerate() {
            if text.starts_with('[') {
                inside = match table {
                    None => true,
                    Some(t) => text.trim() == format!("[{t}]"),
                };
            }
            if inside
                && text.contains(&quoted)
                && !text.trim_start().starts_with('#')
                && !text.starts_with('[')
            {
                return idx + 1;
            }
        }
        1
    }

    pub fn enabled_languages(&self) -> Result<Vec<String>, String> {
        let names = self.names("languages", "enabled");
        if names.is_empty() {
            return Ok(vec!["python".to_string(), "typescript".to_string()]);
        }
        let mut unknown: Vec<String> = names
            .iter()
            .filter(|n| n.as_str() != "python" && n.as_str() != "typescript")
            .cloned()
            .collect();
        if !unknown.is_empty() {
            unknown.sort();
            unknown.dedup();
            return Err(format!(
                "[languages] enabled names {}; the frontends are python, typescript",
                unknown.join(", ")
            ));
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for n in names {
            if seen.insert(n.clone()) {
                out.push(n);
            }
        }
        Ok(out)
    }

    pub fn policy_int(&self, rule: &str, section: &str, default: usize) -> usize {
        let vals = self.names(rule, section);
        vals.first()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(default)
    }
}

fn is_kind_name(s: &str) -> bool {
    let mut chars = s.bytes();
    matches!(chars.next(), Some(b'a'..=b'z'))
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_rule_name(s: &str) -> bool {
    let mut chars = s.bytes();
    matches!(chars.next(), Some(b'a'..=b'z'))
        && chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_py_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_reasons(
    table: &toml::Value,
    where_: &str,
    problems: &mut Vec<String>,
) -> BTreeMap<String, String> {
    let Some(tbl) = table.as_table() else {
        problems.push(format!("{where_} must be a table of `name = reason`"));
        return BTreeMap::new();
    };
    let mut found = BTreeMap::new();
    for (name, reason) in tbl {
        match reason.as_str() {
            Some(s) if !s.trim().is_empty() => {
                found.insert(name.clone(), s.trim().to_string());
            }
            _ => problems.push(format!(
                "{where_} {} needs a non-empty reason string",
                py_repr(name)
            )),
        }
    }
    found
}

fn parse_reader_entries(
    table: &toml::Value,
    where_: &str,
    problems: &mut Vec<String>,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let Some(tbl) = table.as_table() else {
        problems.push(format!("{where_} must be a table of `name = reason`"));
        return (BTreeMap::new(), BTreeMap::new());
    };
    let mut reasons = BTreeMap::new();
    let mut unless = BTreeMap::new();
    for (name, entry) in tbl {
        if let Some(s) = entry.as_str() {
            if s.trim().is_empty() {
                problems.push(format!(
                    "{where_} {} needs a non-empty reason string",
                    py_repr(name)
                ));
            } else {
                reasons.insert(name.clone(), s.trim().to_string());
            }
            continue;
        }
        let Some(et) = entry.as_table() else {
            problems.push(format!(
                "{where_} {} needs a reason string or a table with `why`",
                py_repr(name)
            ));
            continue;
        };
        let mut unknown: Vec<&str> = et
            .keys()
            .map(|k| k.as_str())
            .filter(|k| *k != "why" && *k != "unless")
            .collect();
        if !unknown.is_empty() {
            unknown.sort();
            problems.push(format!(
                "{where_} {} has unknown keys: {}",
                py_repr(name),
                unknown.join(", ")
            ));
            continue;
        }
        let Some(why) = et
            .get("why")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            problems.push(format!(
                "{where_} {} needs a non-empty `why`",
                py_repr(name)
            ));
            continue;
        };
        match et.get("unless") {
            None => {
                reasons.insert(name.clone(), why.to_string());
            }
            Some(v) => match v.as_str() {
                Some(p) if is_py_identifier(p) => {
                    reasons.insert(name.clone(), why.to_string());
                    unless.insert(name.clone(), p.to_string());
                }
                _ => {
                    problems.push(format!(
                        "{where_} {} needs `unless` to name a parameter",
                        py_repr(name)
                    ));
                }
            },
        }
    }
    (reasons, unless)
}

fn parse_names(value: &toml::Value, where_: &str, problems: &mut Vec<String>) -> Vec<String> {
    let Some(arr) = value.as_array() else {
        problems.push(format!("{where_} must be a list of non-empty strings"));
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        match item.as_str() {
            Some(s) if !s.is_empty() => out.push(s.to_string()),
            _ => {
                problems.push(format!("{where_} must be a list of non-empty strings"));
                return Vec::new();
            }
        }
    }
    out
}

fn sections_for(
    rule: &str,
    state: &[String],
    host: &BTreeMap<String, BTreeMap<String, Shape>>,
) -> BTreeMap<String, Shape> {
    if rule == "ambient" {
        return state.iter().map(|k| (k.clone(), Shape::Names)).collect();
    }
    if rule == "ambient-readers" {
        let mut m = builtin_rule_sections(rule).unwrap_or_default();
        for k in state {
            m.insert(k.clone(), Shape::Readers);
        }
        return m;
    }
    builtin_rule_sections(rule)
        .or_else(|| host.get(rule).cloned())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
pub(crate) struct ContractEdge {
    pub consumers: Vec<String>,
    pub inputs: Vec<String>,
}

fn contract_path(path: &str) -> bool {
    !path
        .chars()
        .any(|c| c.is_ascii_control() || "\\:*?[]".contains(c))
        && path
            .strip_suffix('/')
            .unwrap_or(path)
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".." | ".git"))
}

pub(crate) fn test_graph_names_problem(section: &str, names: &[String]) -> Option<&'static str> {
    match section {
        "guarded-globals"
            if names.iter().any(|name| {
                !matches!(
                    name.as_str(),
                    "EventSource" | "WebSocket" | "XMLHttpRequest" | "fetch"
                )
            }) =>
        {
            Some("only accepts EventSource, WebSocket, XMLHttpRequest, fetch")
        }
        "native-paths" if names.iter().any(|path| !contract_path(path)) => {
            Some("requires repository-relative paths")
        }
        _ => None,
    }
}

pub(crate) fn native_path(path: &str, prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|prefix| crate::model::within(path, prefix.trim_end_matches('/')))
}

fn contract_paths(value: Option<&toml::Value>) -> Option<Vec<String>> {
    let paths = value?.as_array()?;
    if paths.is_empty() {
        return None;
    }
    paths
        .iter()
        .map(|path| {
            path.as_str()
                .filter(|p| contract_path(p))
                .map(str::to_owned)
        })
        .collect()
}

pub(crate) fn parse_contract_edges(
    value: &toml::Value,
    problems: &mut Vec<String>,
) -> Vec<ContractEdge> {
    let where_ = "[test-graph.contract-edges]";
    let Some(rows) = value.as_array() else {
        problems.push(format!("{where_} must be an array of tables"));
        return Vec::new();
    };
    let mut edges = Vec::new();
    for row in rows {
        let Some(row) = row.as_table().filter(|row| {
            row.len() == 2 && row.contains_key("consumers") && row.contains_key("inputs")
        }) else {
            problems.push(format!(
                "{where_} entries must contain consumers and inputs"
            ));
            continue;
        };
        match (
            contract_paths(row.get("consumers")),
            contract_paths(row.get("inputs")),
        ) {
            (Some(consumers), Some(inputs)) => edges.push(ContractEdge { consumers, inputs }),
            _ => problems.push(format!(
                "{where_} requires non-empty lists of repository-relative paths"
            )),
        }
    }
    edges
}

pub fn parse_policy_text(text: &str) -> (Policy, Vec<String>) {
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let doc: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return (
                Policy {
                    lines,
                    ..Policy::default()
                },
                vec![format!("invalid TOML: {e}")],
            );
        }
    };
    let Some(root) = doc.as_table() else {
        return (
            Policy {
                lines,
                ..Policy::default()
            },
            vec!["invalid TOML: root must be a table".to_string()],
        );
    };
    let mut problems = Vec::new();

    // host [sections]
    let mut host: BTreeMap<String, BTreeMap<String, Shape>> = BTreeMap::new();
    if let Some(sec_val) = root.get(SECTIONS_TABLE) {
        match sec_val.as_table() {
            None => problems.push(format!("[{SECTIONS_TABLE}] must be a table")),
            Some(sec_tbl) => {
                for (rule, decl_val) in sec_tbl {
                    if BUILTIN_RULES.contains(&rule.as_str())
                        || CHECKER_TABLES.contains(&rule.as_str())
                        || rule == SECTIONS_TABLE
                    {
                        problems.push(format!(
                            "[{SECTIONS_TABLE}.{rule}] names a table the checker owns"
                        ));
                    } else if !is_rule_name(rule) {
                        problems.push(format!(
                            "[{SECTIONS_TABLE}] {} must be a lowercase rule name",
                            py_repr(rule)
                        ));
                    } else if let Some(decl_tbl) = decl_val.as_table() {
                        let mut valid = true;
                        let mut map = BTreeMap::new();
                        for (sec, shape_val) in decl_tbl {
                            match shape_val.as_str() {
                                Some("names") => {
                                    map.insert(sec.clone(), Shape::Names);
                                }
                                Some("reasons") => {
                                    map.insert(sec.clone(), Shape::Reasons);
                                }
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                        if valid {
                            host.insert(rule.clone(), map);
                        } else {
                            problems.push(format!(
                                "[{SECTIONS_TABLE}.{rule}] maps each section to 'names' or 'reasons'"
                            ));
                        }
                    } else {
                        problems.push(format!(
                            "[{SECTIONS_TABLE}.{rule}] maps each section to 'names' or 'reasons'"
                        ));
                    }
                }
            }
        }
    }

    let known_top: Vec<String> = CHECKER_TABLES
        .iter()
        .chain(BUILTIN_RULES.iter())
        .map(|s| (*s).to_string())
        .chain(host.keys().cloned())
        .collect();
    for name in root.keys() {
        if name != SECTIONS_TABLE && !known_top.contains(name) {
            problems.push(format!(
                "unknown table {}; the tables are {}, and a host rule's table is declared under [{SECTIONS_TABLE}]",
                py_repr(name),
                known_top.join(", ")
            ));
        }
    }

    let empty_tbl = toml::Value::Table(toml::map::Map::new());
    let ext_v = root.get("external").unwrap_or(&empty_tbl);
    let dyn_v = root.get("dynamic-attrs").unwrap_or(&empty_tbl);
    let loads_v = root.get("loads").unwrap_or(&empty_tbl);
    let def_v = root.get("default-arguments").unwrap_or(&empty_tbl);
    let (external, dynamic_attrs, loads, _default_arguments) =
        if ext_v.is_table() && dyn_v.is_table() && loads_v.is_table() && def_v.is_table() {
            let ext = parse_reasons(ext_v, "[external]", &mut problems);
            let dyn_a = parse_reasons(dyn_v, "[dynamic-attrs]", &mut problems);
            let mut lds = BTreeMap::new();
            for (path, targets) in loads_v.as_table().unwrap() {
                if let Some(arr) = targets.as_array() {
                    if arr.iter().all(|v| v.is_str()) {
                        lds.insert(
                            path.clone(),
                            arr.iter()
                                .map(|v| v.as_str().unwrap().to_string())
                                .collect(),
                        );
                    } else {
                        problems.push(format!(
                            "[loads] {} must be a list of directories",
                            py_repr(path)
                        ));
                    }
                } else {
                    problems.push(format!(
                        "[loads] {} must be a list of directories",
                        py_repr(path)
                    ));
                }
            }
            let defs: Vec<String> = def_v.as_table().unwrap().keys().cloned().collect();
            (ext, dyn_a, lds, defs)
        } else {
            problems.push("every table must be a table".to_string());
            (
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                Vec::new(),
            )
        };

    // state kinds from [ambient]
    let mut state_kinds = Vec::new();
    if let Some(amb_tbl) = root.get("ambient").and_then(|v| v.as_table()) {
        for name in amb_tbl.keys() {
            if OS_KINDS.contains(&name.as_str()) {
                problems.push(format!(
                    "[ambient] {} is a kind of the standard library ({}): declare only the state this repository keeps itself",
                    py_repr(name),
                    OS_KINDS.join(", ")
                ));
            } else if !is_kind_name(name) {
                problems.push(format!(
                    "[ambient] {} must be a lowercase kind name such as `settings`",
                    py_repr(name)
                ));
            } else {
                state_kinds.push(name.clone());
            }
        }
    }

    let mut listed = BTreeMap::new();
    let mut named = BTreeMap::new();
    let mut unless = BTreeMap::new();
    let mut contract_edges = Vec::new();

    for rule in BUILTIN_RULES
        .iter()
        .map(|s| (*s).to_string())
        .chain(host.keys().cloned())
    {
        let Some(rule_val) = root.get(&rule) else {
            continue;
        };
        let Some(rule_tbl) = rule_val.as_table() else {
            problems.push(format!("[{rule}] must be a table"));
            continue;
        };
        let secs = sections_for(&rule, &state_kinds, &host);
        for (section, value) in rule_tbl {
            if rule == "ambient" && !state_kinds.contains(section) {
                continue;
            }
            let shape = secs.get(section).or_else(|| secs.get(ANY_SECTION)).copied();
            let where_ = if shape == Some(Shape::Names) {
                format!("[{rule}] {section}")
            } else {
                format!("[{rule}.{section}]")
            };
            match shape {
                Some(Shape::ContractEdges) => {
                    contract_edges = parse_contract_edges(value, &mut problems)
                }
                Some(Shape::Reasons) => {
                    listed.insert(
                        (rule.clone(), section.clone()),
                        parse_reasons(value, &where_, &mut problems),
                    );
                }
                Some(Shape::Readers) => {
                    let (r, u) = parse_reader_entries(value, &where_, &mut problems);
                    listed.insert((rule.clone(), section.clone()), r);
                    if !u.is_empty() {
                        unless.insert((rule.clone(), section.clone()), u);
                    }
                }
                Some(Shape::Names) => {
                    if rule == "test-cache" && section == "unknown-external" {
                        if let Some(mode @ ("assume-clean" | "unsafe")) = value.as_str() {
                            named.insert((rule.clone(), section.clone()), vec![mode.to_owned()]);
                        } else {
                            problems.push(format!("{where_} must be one of assume-clean, unsafe"));
                        }
                    } else if rule == "comments" {
                        if section == "allow-fixture-docstrings" {
                            if let Some(b) = value.as_bool() {
                                named.insert(
                                    (rule.clone(), section.clone()),
                                    vec![if b { "true" } else { "false" }.to_string()],
                                );
                            } else {
                                problems.push(format!("{where_} must be a boolean"));
                            }
                        } else if matches!(section.as_str(), "mode" | "baseline" | "link-prefix") {
                            match value.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                None => {
                                    problems.push(format!("{where_} must be a non-empty string"));
                                }
                                Some(cleaned) => {
                                    if section == "mode"
                                        && !matches!(cleaned, "off" | "ratchet" | "strict")
                                    {
                                        problems.push(format!(
                                            "{where_} must be one of off, ratchet, strict, not {}",
                                            py_repr(cleaned)
                                        ));
                                    } else {
                                        named.insert(
                                            (rule.clone(), section.clone()),
                                            vec![cleaned.to_string()],
                                        );
                                    }
                                }
                            }
                        } else {
                            let vals = parse_names(value, &where_, &mut problems);
                            named.insert((rule.clone(), section.clone()), vals);
                        }
                    } else if rule == "purity"
                        && section.starts_with("max-")
                        && value.as_integer().is_some_and(|n| n >= 1)
                    {
                        named.insert(
                            (rule.clone(), section.clone()),
                            vec![value.as_integer().unwrap().to_string()],
                        );
                    } else {
                        let vals = parse_names(value, &where_, &mut problems);
                        if rule == "test-graph"
                            && let Some(problem) = test_graph_names_problem(section, &vals)
                        {
                            problems.push(format!("{where_} {problem}"));
                        } else {
                            named.insert((rule.clone(), section.clone()), vals);
                        }
                    }
                }
                None => {
                    let mut known: Vec<&str> = secs.keys().map(|s| s.as_str()).collect();
                    known.sort();
                    problems.push(format!(
                        "[{rule}] has no section {}; the sections are {}",
                        py_repr(section),
                        known.join(", ")
                    ));
                }
            }
        }
    }

    (
        Policy {
            contract_edges,
            external,
            dynamic_attrs,
            loads,
            listed,
            named,
            unless,
            lines,
            state_kinds,
        },
        problems,
    )
}

pub fn load_policy(universe: &crate::universe::Universe) -> (Policy, Vec<Diagnostic>) {
    if !universe.files.contains(POLICY) {
        return (Policy::default(), Vec::new());
    }
    let text = universe.load_text(POLICY).unwrap_or_default();
    let (policy, mut problems) = parse_policy_text(&text);
    let paths: BTreeSet<_> = policy
        .contract_edges
        .iter()
        .flat_map(|edge| edge.inputs.iter().chain(&edge.consumers))
        .collect();
    for path in paths {
        let found = if let Some(dir) = path.strip_suffix('/') {
            universe.dirs.contains(dir)
        } else {
            universe.files.contains(path)
        };
        if !found {
            problems.push(format!("[test-graph.contract-edges] missing path {path}"));
        }
    }
    let diags = problems
        .into_iter()
        .map(|m| Diagnostic::plain(POLICY, 1, Code::PolicySyntax, m))
        .collect();
    (policy, diags)
}

pub fn check_policy(
    manifests: &BTreeMap<String, crate::manifest::Manifest>,
    policy: &Policy,
) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    found.extend(check_budget(
        policy,
        "approved-patches",
        "files",
        "max-files",
        "files are approved to patch",
        "repay one approved file's patches and drop its entry, or raise the ceiling in the same change and say in review what the new file hides",
    ));
    // injected-shapes
    for key in policy.reasons("injected-calls", "sites").keys() {
        let (path, rest) = key.split_once('#').unwrap_or(("", ""));
        let (func, method) = rest.rsplit_once('#').unwrap_or(("", ""));
        if path.ends_with(".py") && !func.is_empty() && method.contains('.') && !key.contains(' ') {
            continue;
        }
        found.push(Diagnostic::with_hints(
            POLICY,
            policy.line_of(key, Some("injected-calls.sites")),
            Code::PolicySyntax,
            format!(
                "[injected-calls.sites] {} is not `path.py#function#receiver.method`",
                py_repr(key)
            ),
            vec![
                "name the file, the function and the call whose receiver is a parameter of that function; a site that names no call the scanner can find is a stale approval".to_string(),
            ],
        ));
    }
    found.extend(check_budget(
        policy,
        "injected-calls",
        "sites",
        "max-sites",
        "sites are declared injected calls",
        "repay one site (convert the call to a handed value) and drop its entry, or raise the ceiling in the same change and say in review what the new site hides",
    ));

    for manifest in manifests.values() {
        for name in manifest.external.keys() {
            let site = if manifest.directory.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", manifest.directory)
            };
            if !policy.external.contains_key(&site) {
                found.push(unlisted_diag(manifest, name, "external", ""));
            }
        }
        for name in manifest.dynamic_attrs.keys() {
            let site = if manifest.directory.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", manifest.directory)
            };
            if !policy.dynamic_attrs.contains_key(&site) {
                found.push(unlisted_diag(manifest, name, "dynamic-attrs", ""));
            }
        }
        for (name, targets) in &manifest.loads {
            let site = if manifest.directory.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", manifest.directory)
            };
            let listed = policy.loads.get(&site);
            let missing: Vec<&str> = targets
                .iter()
                .filter(|t| !listed.is_some_and(|l| l.contains(t)))
                .map(|s| s.as_str())
                .collect();
            if !missing.is_empty() {
                found.push(unlisted_diag(manifest, name, "loads", &missing.join(", ")));
            }
        }
    }
    found
}

fn check_budget(
    policy: &Policy,
    rule: &str,
    section: &str,
    ceiling_key: &str,
    what: &str,
    action: &str,
) -> Vec<Diagnostic> {
    let ceiling = policy.names(rule, ceiling_key);
    if ceiling.is_empty() {
        return Vec::new();
    }
    let line = policy.line_of(ceiling_key, Some(rule));
    if ceiling.len() != 1
        || ceiling[0].is_empty()
        || !ceiling[0].bytes().all(|b| b.is_ascii_digit())
    {
        let refs: Vec<&str> = ceiling.iter().map(|s| s.as_str()).collect();
        return vec![Diagnostic::with_hints(
            POLICY,
            line,
            Code::PolicySyntax,
            format!(
                "[{rule}] {ceiling_key} must be one count, not {}",
                format_py_list(&refs)
            ),
            vec![format!(
                "state the ceiling as a single number, e.g. {ceiling_key} = [\"6\"]"
            )],
        )];
    }
    let limit: usize = ceiling[0].parse().unwrap();
    let count = policy.reasons(rule, section).len();
    if count <= limit {
        return Vec::new();
    }
    vec![Diagnostic::with_hints(
        POLICY,
        line,
        Code::ApprovedBudget,
        format!("{count} {what}; [{rule}] {ceiling_key} is {}", ceiling[0]),
        vec![action.to_string()],
    )]
}

fn unlisted_diag(
    manifest: &crate::manifest::Manifest,
    name: &str,
    table: &str,
    detail: &str,
) -> Diagnostic {
    let site = if manifest.directory.is_empty() {
        name.to_string()
    } else {
        format!("{}/{name}", manifest.directory)
    };
    let what = if detail.is_empty() {
        String::new()
    } else {
        format!(" -> {detail}")
    };
    Diagnostic::with_hints(
        manifest.path(),
        manifest.line_of(name),
        Code::UnlistedAllowance,
        format!("[{table}] {site}{what} is not listed in {POLICY}"),
        vec![format!(
            "a [{table}] allowance is a decision, not an edit: it exists only where {POLICY} lists it, and a reason written in the manifest does not count; rewrite the code as a static import, or ask the maintainers to list the site"
        )],
    )
}
