use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::manifest::{Manifest, load_manifests};
use crate::model::{OS_KINDS, parent_of, py_repr};
use crate::py_json::{PyJson, format_pretty};
use crate::universe::{MANIFEST, Universe};

pub(crate) const POLICY: &str = "meizel.policy.toml";
const CHECKER_TABLES: &[&str] = &["external", "dynamic-attrs", "loads", "default-arguments"];
const SECTIONS_TABLE: &str = "sections";
const ANY_SECTION: &str = "*";

const ADDED: &str = "added";
const REMOVED: &str = "removed";
const MODIFIED: &str = "modified";
const MOVED: &str = "moved";
const NARROWER: &str = "narrower";
const WIDER: &str = "wider";
const UNKNOWN: &str = "unknown";

const ALLOWANCES: &[&str] = &[
    "external",
    "dynamic-attrs",
    "loads",
    "default-arguments",
    "roots",
    "state",
];
const UNLESS_SUFFIX: &str = " unless";

const DIRECTIONS: &[(&str, &str, &str)] = &[
    (
        NARROWER,
        "Narrower",
        "the checker stops reporting a site it used to",
    ),
    (WIDER, "Wider", "the checker reports a site it did not"),
    (
        UNKNOWN,
        "Direction unknown",
        "the change is real and the table's own format does not say which way it points",
    ),
];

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shape {
    Reasons,
    Readers,
    Names,
    ContractEdges,
}

impl Shape {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Shape::Reasons => "reasons",
            Shape::Readers => "readers",
            Shape::Names => "names",
            Shape::ContractEdges => "contract-edges",
        }
    }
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

#[derive(Debug, Clone, Default)]
pub(crate) struct PolicyFull {
    contract_edges: Vec<crate::policy::ContractEdge>,
    pub external: BTreeMap<String, String>,
    pub dynamic_attrs: BTreeMap<String, String>,
    pub loads: BTreeMap<String, Vec<String>>,
    pub default_arguments: Vec<String>,
    pub listed: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub named: BTreeMap<(String, String), Vec<String>>,
    pub unless: BTreeMap<(String, String), BTreeMap<String, String>>,
    pub state_kinds: Vec<String>,
    pub sections: BTreeMap<String, BTreeMap<String, Shape>>,
}

impl PolicyFull {
    fn section_shape(&self, rule: &str, section: &str) -> Option<Shape> {
        let secs = sections_for(rule, &self.state_kinds, &self.sections);
        secs.get(section).or_else(|| secs.get(ANY_SECTION)).copied()
    }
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

fn is_kind_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_rule_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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
            .map(String::as_str)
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
            .and_then(toml::Value::as_str)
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

fn parse_host_sections(
    root: &toml::map::Map<String, toml::Value>,
    problems: &mut Vec<String>,
) -> BTreeMap<String, BTreeMap<String, Shape>> {
    let Some(sec_val) = root.get(SECTIONS_TABLE) else {
        return BTreeMap::new();
    };
    let Some(sec_tbl) = sec_val.as_table() else {
        problems.push(format!("[{SECTIONS_TABLE}] must be a table"));
        return BTreeMap::new();
    };
    let mut found = BTreeMap::new();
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
                found.insert(rule.clone(), map);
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
    found
}

fn infer_host_sections(
    root: &toml::map::Map<String, toml::Value>,
    declared: &BTreeMap<String, BTreeMap<String, Shape>>,
) -> BTreeMap<String, BTreeMap<String, Shape>> {
    let mut found = BTreeMap::new();
    for (name, val) in root {
        if CHECKER_TABLES.contains(&name.as_str())
            || BUILTIN_RULES.contains(&name.as_str())
            || declared.contains_key(name)
            || name == SECTIONS_TABLE
        {
            continue;
        }
        let Some(table) = val.as_table() else {
            continue;
        };
        let mut secs = BTreeMap::new();
        for (section, entry) in table {
            let shape = if entry.is_array() {
                Shape::Names
            } else {
                Shape::Reasons
            };
            secs.insert(section.clone(), shape);
        }
        found.insert(name.clone(), secs);
    }
    found
}

pub(crate) fn parse_policy_full(text: &str, infer: bool) -> (PolicyFull, Vec<String>) {
    let doc: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => return (PolicyFull::default(), vec![format!("invalid TOML: {e}")]),
    };
    let Some(root) = doc.as_table() else {
        return (
            PolicyFull::default(),
            vec!["invalid TOML: root must be a table".to_string()],
        );
    };
    let mut problems = Vec::new();
    let mut host = parse_host_sections(root, &mut problems);
    if infer {
        for (k, v) in infer_host_sections(root, &host) {
            host.insert(k, v);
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
    let (external, dynamic_attrs, loads, default_arguments) =
        if ext_v.is_table() && dyn_v.is_table() && loads_v.is_table() && def_v.is_table() {
            let ext = parse_reasons(ext_v, "[external]", &mut problems);
            let dyn_a = parse_reasons(dyn_v, "[dynamic-attrs]", &mut problems);
            let mut lds = BTreeMap::new();
            if let Some(loads_tbl) = loads_v.as_table() {
                for (path, targets) in loads_tbl {
                    if let Some(arr) = targets.as_array()
                        && arr.iter().all(toml::Value::is_str)
                    {
                        lds.insert(
                            path.clone(),
                            arr.iter()
                                .filter_map(toml::Value::as_str)
                                .map(str::to_string)
                                .collect(),
                        );
                    } else {
                        problems.push(format!(
                            "[loads] {} must be a list of directories",
                            py_repr(path)
                        ));
                    }
                }
            }
            let defs = def_v
                .as_table()
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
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

    let mut state_kinds = Vec::new();
    if let Some(amb_tbl) = root.get("ambient").and_then(toml::Value::as_table) {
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
    let all_rules: Vec<String> = BUILTIN_RULES
        .iter()
        .map(|s| (*s).to_string())
        .chain(host.keys().cloned())
        .collect();
    for rule in all_rules {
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
                    contract_edges = crate::policy::parse_contract_edges(value, &mut problems);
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
                        parse_comment_section(section, value, &where_, &mut named, &mut problems);
                    } else if rule == "purity"
                        && section.starts_with("max-")
                        && let Some(n) = value.as_integer().filter(|&n| n >= 1)
                    {
                        named.insert((rule.clone(), section.clone()), vec![n.to_string()]);
                    } else {
                        let vals = parse_names(value, &where_, &mut problems);
                        if rule == "test-graph"
                            && let Some(problem) =
                                crate::policy::test_graph_names_problem(section, &vals)
                        {
                            problems.push(format!("{where_} {problem}"));
                        } else {
                            named.insert((rule.clone(), section.clone()), vals);
                        }
                    }
                }
                None => {
                    let mut known: Vec<&str> = secs.keys().map(String::as_str).collect();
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
        PolicyFull {
            contract_edges,
            external,
            dynamic_attrs,
            loads,
            default_arguments,
            listed,
            named,
            unless,
            state_kinds,
            sections: host,
        },
        problems,
    )
}

fn parse_comment_section(
    section: &str,
    value: &toml::Value,
    where_: &str,
    named: &mut BTreeMap<(String, String), Vec<String>>,
    problems: &mut Vec<String>,
) {
    if section == "allow-fixture-docstrings" {
        if let Some(b) = value.as_bool() {
            named.insert(
                ("comments".to_string(), section.to_string()),
                vec![if b { "true" } else { "false" }.to_string()],
            );
        } else {
            problems.push(format!("{where_} must be a boolean"));
        }
        return;
    }
    if matches!(section, "mode" | "baseline" | "link-prefix") {
        let Some(cleaned) = value.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            problems.push(format!("{where_} must be a non-empty string"));
            return;
        };
        if section == "mode" && !matches!(cleaned, "off" | "ratchet" | "strict") {
            problems.push(format!(
                "{where_} must be one of off, ratchet, strict, not {}",
                py_repr(cleaned)
            ));
            return;
        }
        named.insert(
            ("comments".to_string(), section.to_string()),
            vec![cleaned.to_string()],
        );
        return;
    }
    let vals = parse_names(value, where_, problems);
    named.insert(("comments".to_string(), section.to_string()), vals);
}

pub(crate) fn policy_at(universe: &Universe, git_ref: &str) -> Result<PolicyFull, String> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref}: not a git ref"));
    }
    let Some(raw) = universe.git_show(git_ref, POLICY) else {
        return Ok(PolicyFull::default());
    };
    let (policy, problems) = parse_policy_full(&raw, true);
    if let Some(first) = problems.first() {
        return Err(format!("{git_ref}:{POLICY}: {first}"));
    }
    Ok(policy)
}

pub(crate) fn load_policy_full(universe: &Universe) -> PolicyFull {
    if !universe.files.contains(POLICY) {
        return PolicyFull::default();
    }
    let text = universe.load_text(POLICY).unwrap_or_default();
    parse_policy_full(&text, false).0
}

fn diff_table(
    lines: &mut Vec<String>,
    name: &str,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) {
    let show = |k: &str, v: &str| {
        if v.is_empty() {
            k.to_string()
        } else {
            format!("{k} = {v}")
        }
    };
    for (k, v) in after {
        if !before.contains_key(k) {
            lines.push(format!("+ [{name}] {}", show(k, v)));
        }
    }
    for (k, v) in before {
        if !after.contains_key(k) {
            lines.push(format!("- [{name}] {}", show(k, v)));
        }
    }
    for (k, old_v) in before {
        if let Some(new_v) = after.get(k)
            && old_v != new_v
        {
            lines.push(format!("~ [{name}] {k}: {old_v} -> {new_v}"));
        }
    }
}

pub(crate) fn policy_changes(old: &PolicyFull, new: &PolicyFull) -> Vec<String> {
    let mut lines = Vec::new();
    diff_table(&mut lines, "external", &old.external, &new.external);
    diff_table(
        &mut lines,
        "dynamic-attrs",
        &old.dynamic_attrs,
        &new.dynamic_attrs,
    );
    let old_loads: BTreeMap<String, String> = old
        .loads
        .iter()
        .map(|(k, v)| (k.clone(), format!("[{}]", v.join(", "))))
        .collect();
    let new_loads: BTreeMap<String, String> = new
        .loads
        .iter()
        .map(|(k, v)| (k.clone(), format!("[{}]", v.join(", "))))
        .collect();
    diff_table(&mut lines, "loads", &old_loads, &new_loads);

    let old_defs: BTreeMap<String, String> = old
        .default_arguments
        .iter()
        .map(|k| (k.clone(), String::new()))
        .collect();
    let new_defs: BTreeMap<String, String> = new
        .default_arguments
        .iter()
        .map(|k| (k.clone(), String::new()))
        .collect();
    diff_table(&mut lines, "default-arguments", &old_defs, &new_defs);

    let empty = BTreeMap::new();
    let listed_keys: BTreeSet<&(String, String)> =
        old.listed.keys().chain(new.listed.keys()).collect();
    for key in listed_keys {
        let before = old.listed.get(key).unwrap_or(&empty);
        let after = new.listed.get(key).unwrap_or(&empty);
        diff_table(&mut lines, &format!("{}.{}", key.0, key.1), before, after);
    }

    let unless_keys: BTreeSet<&(String, String)> =
        old.unless.keys().chain(new.unless.keys()).collect();
    for key in unless_keys {
        let before: BTreeMap<String, String> = old
            .unless
            .get(key)
            .map(|m| {
                m.iter()
                    .map(|(k, p)| (k.clone(), format!("unless {p}")))
                    .collect()
            })
            .unwrap_or_default();
        let after: BTreeMap<String, String> = new
            .unless
            .get(key)
            .map(|m| {
                m.iter()
                    .map(|(k, p)| (k.clone(), format!("unless {p}")))
                    .collect()
            })
            .unwrap_or_default();
        diff_table(
            &mut lines,
            &format!("{}.{} unless", key.0, key.1),
            &before,
            &after,
        );
    }

    let named_keys: BTreeSet<&(String, String)> =
        old.named.keys().chain(new.named.keys()).collect();
    for key in named_keys {
        let before: BTreeMap<String, String> = old
            .named
            .get(key)
            .map(|v| v.iter().map(|n| (n.clone(), String::new())).collect())
            .unwrap_or_default();
        let after: BTreeMap<String, String> = new
            .named
            .get(key)
            .map(|v| v.iter().map(|n| (n.clone(), String::new())).collect())
            .unwrap_or_default();
        diff_table(&mut lines, &format!("{}.{}", key.0, key.1), &before, &after);
    }

    lines
}

pub(crate) fn policy_diff_lines(universe: &Universe, against: &str) -> Result<Vec<String>, String> {
    let old = policy_at(universe, against)?;
    let new = load_policy_full(universe);
    Ok(policy_changes(&old, &new))
}

pub(crate) fn renames_since(
    universe: &Universe,
    base: &str,
) -> Result<BTreeMap<String, String>, String> {
    if base.starts_with('-') {
        return Err(format!("{base}: not a git ref"));
    }
    let bytes = universe
        .run_git(&["diff", "-M", "-l0", "--name-status", "-z", base, "--"])
        .map_err(|e| e.to_string())?;
    let parts: Vec<&str> = bytes
        .split(|&b| b == 0)
        .map(|s| std::str::from_utf8(s).map_err(|e| format!("non-UTF-8 git diff path: {e}")))
        .collect::<Result<_, _>>()?;
    let mut found = BTreeMap::new();
    let mut deleted = BTreeSet::new();
    let mut added = BTreeSet::new();
    let mut index = 0;
    while index < parts.len() && !parts[index].is_empty() {
        let status = parts[index];
        if (status.starts_with('R') || status.starts_with('C')) && index + 2 < parts.len() {
            if status.starts_with('R') {
                let old = parts[index + 1];
                let new = parts[index + 2];
                if old.rsplit('/').next() != Some(MANIFEST)
                    && new.rsplit('/').next() != Some(MANIFEST)
                {
                    found.insert(old.to_string(), new.to_string());
                }
            }
            index += 3;
        } else {
            let path = parts[index + 1];
            if path.rsplit('/').next() != Some(MANIFEST) {
                match status {
                    "D" => {
                        deleted.insert(path);
                    }
                    "A" => {
                        added.insert(path);
                    }
                    _ => {}
                }
            }
            index += 2;
        }
    }
    if !found.is_empty() && !deleted.is_empty() && !added.is_empty() {
        found.extend(directory_renames(universe, &found, &deleted, &added));
    }
    Ok(found)
}

fn directory_renames(
    universe: &Universe,
    moved: &BTreeMap<String, String>,
    deleted: &BTreeSet<&str>,
    added: &BTreeSet<&str>,
) -> BTreeMap<String, String> {
    // Only Git's own same-suffix pairs establish a move out of an emptied directory.
    let mut destinations: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (old, new) in moved {
        let (mut old, mut new) = (old.as_str(), new.as_str());
        while let (Some((old_dir, old_name)), Some((new_dir, new_name))) =
            (old.rsplit_once('/'), new.rsplit_once('/'))
        {
            if old_dir == new_dir || old_name != new_name {
                break;
            }
            if !universe.dirs.contains(old_dir) {
                destinations.entry(old_dir).or_default().insert(new_dir);
            }
            (old, new) = (old_dir, new_dir);
        }
    }
    let directories: BTreeMap<&str, &str> = destinations
        .into_iter()
        .filter(|(_, news)| news.len() == 1)
        .map(|(old, news)| (old, *news.first().unwrap()))
        .collect();
    let mut sources: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for &old in deleted {
        let mut directory = parent_of(old);
        while !directory.is_empty() {
            if let Some(new_dir) = directories.get(directory)
                && let Some(&new) =
                    added.get(format!("{new_dir}{}", &old[directory.len()..]).as_str())
            {
                sources.entry(new).or_default().push(old);
                break;
            }
            directory = parent_of(directory);
        }
    }
    // Each source chooses its deepest match. A destination contested by two sources is ambiguous.
    sources
        .into_iter()
        .filter(|(_, olds)| olds.len() == 1)
        .map(|(new, olds)| (olds[0].to_string(), new.to_string()))
        .collect()
}

#[derive(Debug, Clone)]
struct Item {
    source: String,
    table: String,
    name: String,
    value: String,
    shape: Option<Shape>,
}

#[derive(Debug, Clone)]
struct Change {
    kind: &'static str,
    source: String,
    table: String,
    name: String,
    value: String,
    before: String,
    direction: &'static str,
}

type SurfaceKey = (String, String, String);

fn table_shape(table: &str) -> Option<Shape> {
    if ALLOWANCES.contains(&table) || table.ends_with(UNLESS_SUFFIX) {
        return Some(Shape::Reasons);
    }
    let (rule, section) = table.split_once('.').unwrap_or((table, ""));
    if rule == "ambient" || rule == "ambient-readers" {
        return Some(Shape::Names);
    }
    builtin_rule_sections(rule).and_then(|m| m.get(section).copied())
}

fn direction_of(table: &str, kind: &str, declared: Option<Shape>) -> &'static str {
    let Some(shape) = declared.or_else(|| table_shape(table)) else {
        return UNKNOWN;
    };
    if kind != ADDED && kind != REMOVED {
        return UNKNOWN;
    }
    let narrows = (shape == Shape::Reasons) == (kind == ADDED);
    if narrows { NARROWER } else { WIDER }
}

fn format_kinds(kinds: &[String]) -> String {
    format!("[{}]", kinds.join(", "))
}

fn host_shape(policy: &PolicyFull, rule: &str, section: &str) -> Option<Shape> {
    if policy.sections.contains_key(rule) {
        policy.section_shape(rule, section)
    } else {
        None
    }
}

fn policy_items(policy: &PolicyFull) -> Vec<Item> {
    let mut found = Vec::new();
    for (path, reason) in &policy.external {
        found.push(Item {
            source: POLICY.to_string(),
            table: "external".to_string(),
            name: path.clone(),
            value: reason.clone(),
            shape: None,
        });
    }
    for (path, reason) in &policy.dynamic_attrs {
        found.push(Item {
            source: POLICY.to_string(),
            table: "dynamic-attrs".to_string(),
            name: path.clone(),
            value: reason.clone(),
            shape: None,
        });
    }
    for (path, targets) in &policy.loads {
        for target in targets {
            found.push(Item {
                source: POLICY.to_string(),
                table: "loads".to_string(),
                name: format!("{path} -> {target}"),
                value: String::new(),
                shape: None,
            });
        }
    }
    for name in &policy.default_arguments {
        found.push(Item {
            source: POLICY.to_string(),
            table: "default-arguments".to_string(),
            name: name.clone(),
            value: String::new(),
            shape: None,
        });
    }
    for ((rule, section), entries) in &policy.listed {
        let shape = host_shape(policy, rule, section);
        let table = format!("{rule}.{section}");
        for (name, reason) in entries {
            found.push(Item {
                source: POLICY.to_string(),
                table: table.clone(),
                name: name.clone(),
                value: reason.clone(),
                shape,
            });
        }
    }
    for ((rule, section), params) in &policy.unless {
        let table = format!("{rule}.{section} unless");
        for (name, parameter) in params {
            found.push(Item {
                source: POLICY.to_string(),
                table: table.clone(),
                name: name.clone(),
                value: format!("unless {parameter}"),
                shape: None,
            });
        }
    }
    for ((rule, section), names) in &policy.named {
        let shape = host_shape(policy, rule, section);
        let table = format!("{rule}.{section}");
        for name in names {
            found.push(Item {
                source: POLICY.to_string(),
                table: table.clone(),
                name: name.clone(),
                value: String::new(),
                shape,
            });
        }
    }
    found
}

fn manifest_items(manifest: &Manifest) -> Vec<Item> {
    let path = manifest.path();
    let mut found = Vec::new();
    for (name, root) in &manifest.roots {
        found.push(Item {
            source: path.clone(),
            table: "roots".to_string(),
            name: name.clone(),
            value: format_kinds(&root.kinds),
            shape: None,
        });
    }
    for (name, kinds) in &manifest.state {
        found.push(Item {
            source: path.clone(),
            table: "state".to_string(),
            name: name.clone(),
            value: format_kinds(kinds),
            shape: None,
        });
    }
    found
}

fn item_path(item: &Item) -> Option<String> {
    match item.table.as_str() {
        "roots" | "state" => {
            let dir = item.source.rsplit_once('/').map_or("", |(d, _)| d);
            Some(if dir.is_empty() {
                item.name.clone()
            } else {
                format!("{dir}/{}", item.name)
            })
        }
        "external" | "dynamic-attrs" => Some(item.name.clone()),
        "loads" => Some(
            item.name
                .split_once(" -> ")
                .map_or(item.name.as_str(), |(p, _)| p)
                .to_string(),
        ),
        _ => None,
    }
}

fn moved_changes(
    gone: &BTreeMap<SurfaceKey, Item>,
    came: &BTreeMap<SurfaceKey, Item>,
    renames: &BTreeMap<String, String>,
) -> (Vec<Change>, BTreeSet<SurfaceKey>) {
    let mut index: BTreeMap<(String, String, String), SurfaceKey> = BTreeMap::new();
    for (key, item) in came {
        if let Some(path) = item_path(item) {
            index
                .entry((item.table.clone(), item.value.clone(), path))
                .or_insert_with(|| key.clone());
        }
    }
    let mut found = Vec::new();
    let mut taken = BTreeSet::new();
    for (key, item) in gone {
        let Some(path) = item_path(item) else {
            continue;
        };
        let Some(renamed) = renames.get(&path) else {
            continue;
        };
        let Some(target) = index.get(&(item.table.clone(), item.value.clone(), renamed.clone()))
        else {
            continue;
        };
        if taken.contains(target) {
            continue;
        }
        taken.insert(key.clone());
        taken.insert(target.clone());
        let arrived = &came[target];
        found.push(Change {
            kind: MOVED,
            source: arrived.source.clone(),
            table: arrived.table.clone(),
            name: arrived.name.clone(),
            value: arrived.value.clone(),
            before: item.name.clone(),
            direction: UNKNOWN,
        });
    }
    (found, taken)
}

fn one_side(
    items: &BTreeMap<SurfaceKey, Item>,
    taken: &BTreeSet<SurfaceKey>,
    kind: &'static str,
) -> Vec<Change> {
    items
        .iter()
        .filter(|(k, _)| !taken.contains(*k))
        .map(|(_, item)| Change {
            kind,
            source: item.source.clone(),
            table: item.table.clone(),
            name: item.name.clone(),
            value: item.value.clone(),
            before: String::new(),
            direction: direction_of(&item.table, kind, item.shape),
        })
        .collect()
}

fn edited_changes(
    mine: &BTreeMap<SurfaceKey, Item>,
    theirs: &BTreeMap<SurfaceKey, Item>,
) -> Vec<Change> {
    let mut out = Vec::new();
    for (key, old_item) in mine {
        if let Some(new_item) = theirs.get(key)
            && old_item.value != new_item.value
        {
            out.push(Change {
                kind: MODIFIED,
                source: new_item.source.clone(),
                table: new_item.table.clone(),
                name: new_item.name.clone(),
                value: new_item.value.clone(),
                before: old_item.value.clone(),
                direction: UNKNOWN,
            });
        }
    }
    out
}

fn headline(changes: &[Change], unread: &[(String, String)]) -> String {
    let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
    let mut moved = 0usize;
    for change in changes {
        if change.kind == MOVED {
            moved += 1;
        } else {
            *counted.entry(change.direction).or_insert(0) += 1;
        }
    }
    let mut parts = Vec::new();
    for &(dir, _, _) in DIRECTIONS {
        if let Some(&n) = counted.get(dir)
            && n > 0
        {
            parts.push(format!("{n} {dir}"));
        }
    }
    if moved > 0 {
        parts.push(format!("{moved} moved"));
    }
    if !unread.is_empty() {
        parts.push(format!("{} unread", unread.len()));
    }
    if parts.is_empty() {
        "no change".to_string()
    } else {
        parts.join(", ")
    }
}

fn count_table(changes: &[Change]) -> Vec<String> {
    let mut rows: BTreeMap<(String, String), BTreeMap<&str, usize>> = BTreeMap::new();
    for change in changes {
        *rows
            .entry((change.source.clone(), change.table.clone()))
            .or_default()
            .entry(change.kind)
            .or_insert(0) += 1;
    }
    if rows.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![
        "| source | table | added | removed | modified | moved |".to_string(),
        "| --- | --- | ---: | ---: | ---: | ---: |".to_string(),
    ];
    for ((source, table), counts) in rows {
        let added = counts.get(ADDED).copied().unwrap_or(0);
        let removed = counts.get(REMOVED).copied().unwrap_or(0);
        let modified = counts.get(MODIFIED).copied().unwrap_or(0);
        let moved = counts.get(MOVED).copied().unwrap_or(0);
        lines.push(format!(
            "| `{source}` | `{table}` | {added} | {removed} | {modified} | {moved} |"
        ));
    }
    lines.push(String::new());
    lines
}

fn format_change_line(change: &Change) -> String {
    let where_ = format!(
        "- **{}** `{} [{}]` `{}`",
        change.kind, change.source, change.table, change.name
    );
    if change.kind == MODIFIED {
        return format!("{where_}: `{}` -> `{}`", change.before, change.value);
    }
    if change.kind == MOVED {
        return format!("{where_} was `{}`", change.before);
    }
    if change.value.is_empty() {
        where_
    } else {
        format!("{where_} = {}", change.value)
    }
}

struct Surface {
    items: Vec<Item>,
    unread: Vec<(String, String)>,
}

impl Surface {
    fn of(universe: &Universe, historical: bool) -> Self {
        let mut found = Vec::new();
        let mut unread = Vec::new();
        let mut policy = PolicyFull::default();
        if universe.files.contains(POLICY) {
            let text = universe.load_text(POLICY).unwrap_or_default();
            let (parsed, problems) = parse_policy_full(&text, historical);
            for msg in problems {
                unread.push((POLICY.to_string(), msg));
            }
            policy = parsed;
            found.extend(policy_items(&policy));
        }
        let (manifests, diagnostics) = load_manifests(universe, &policy.state_kinds);
        let mut broken = BTreeSet::new();
        for d in diagnostics {
            broken.insert(d.path.clone());
            unread.push((d.path, format!("line {}: {}", d.line, d.message)));
        }
        for manifest in manifests.values() {
            if !broken.contains(&manifest.path()) {
                found.extend(manifest_items(manifest));
            }
        }
        Self {
            items: found,
            unread,
        }
    }

    fn changes(&self, other: &Surface, renames: &BTreeMap<String, String>) -> Vec<Change> {
        let skip: BTreeSet<&str> = self
            .unread
            .iter()
            .chain(other.unread.iter())
            .map(|(s, _)| s.as_str())
            .collect();
        let mut mine = BTreeMap::new();
        for item in &self.items {
            if !skip.contains(item.source.as_str()) {
                mine.insert(
                    (item.source.clone(), item.table.clone(), item.name.clone()),
                    item.clone(),
                );
            }
        }
        let mut theirs = BTreeMap::new();
        for item in &other.items {
            if !skip.contains(item.source.as_str()) {
                theirs.insert(
                    (item.source.clone(), item.table.clone(), item.name.clone()),
                    item.clone(),
                );
            }
        }
        let gone: BTreeMap<SurfaceKey, Item> = mine
            .iter()
            .filter(|(k, _)| !theirs.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let came: BTreeMap<SurfaceKey, Item> = theirs
            .iter()
            .filter(|(k, _)| !mine.contains_key(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let (mut result, taken) = moved_changes(&gone, &came, renames);
        result.extend(one_side(&gone, &taken, REMOVED));
        result.extend(one_side(&came, &taken, ADDED));
        result.extend(edited_changes(&mine, &theirs));
        result
    }

    fn report(&self, other: &Surface, renames: &BTreeMap<String, String>, against: &str) -> String {
        let changes = self.changes(other, renames);
        let unread: Vec<(String, String)> = self
            .unread
            .iter()
            .chain(other.unread.iter())
            .cloned()
            .collect();
        let mut body = vec![
            format!(
                "### Detection surface against `{against}`: {}",
                headline(&changes, &unread)
            ),
            String::new(),
            "`meizel.policy.toml` and every `meizel.toml`'s `[roots]` and `[state]` decide what the checker still reports. A line here is listed and never required: nothing in this block fails a run. In a Trunk batch the tree also carries the batches queued ahead of this one, so a line may belong to one of them; the member pull requests are the record of who changed it.".to_string(),
            String::new(),
        ];
        body.extend(count_table(&changes));
        if !unread.is_empty() {
            body.push("**Could not be read**, so nothing is claimed about it:".to_string());
            body.push(String::new());
            for (source, why) in &unread {
                body.push(format!("- `{source}`: {why}"));
            }
            body.push(String::new());
        }
        for &(direction, heading, gloss) in DIRECTIONS {
            let listed: Vec<&Change> = changes
                .iter()
                .filter(|c| c.direction == direction && c.kind != MOVED)
                .collect();
            if !listed.is_empty() {
                body.push(format!("**{heading}** - {gloss}:"));
                body.push(String::new());
                for change in listed {
                    body.push(format_change_line(change));
                }
                body.push(String::new());
            }
        }
        let moved: Vec<&Change> = changes.iter().filter(|c| c.kind == MOVED).collect();
        if !moved.is_empty() {
            body.push(
                "**Moved** - one declaration followed its file in git's rename, not a removal and an addition:".to_string(),
            );
            body.push(String::new());
            for change in moved {
                body.push(format_change_line(change));
            }
            body.push(String::new());
        }
        format!("{}\n", body.join("\n").trim_end())
    }
}

fn nested_reasons_json(entries: &BTreeMap<(String, String), BTreeMap<String, String>>) -> PyJson {
    let mut rules: BTreeMap<String, BTreeMap<String, PyJson>> = BTreeMap::new();
    for ((rule, section), map) in entries {
        let mut inner = BTreeMap::new();
        for (k, v) in map {
            inner.insert(k.clone(), PyJson::Str(v.clone()));
        }
        rules
            .entry(rule.clone())
            .or_default()
            .insert(section.clone(), PyJson::Obj(inner));
    }
    PyJson::Obj(
        rules
            .into_iter()
            .map(|(r, s)| (r, PyJson::Obj(s)))
            .collect(),
    )
}

fn nested_names_json(entries: &BTreeMap<(String, String), Vec<String>>) -> PyJson {
    let mut rules: BTreeMap<String, BTreeMap<String, PyJson>> = BTreeMap::new();
    for ((rule, section), vals) in entries {
        rules.entry(rule.clone()).or_default().insert(
            section.clone(),
            PyJson::Arr(vals.iter().cloned().map(PyJson::Str).collect()),
        );
    }
    PyJson::Obj(
        rules
            .into_iter()
            .map(|(r, s)| (r, PyJson::Obj(s)))
            .collect(),
    )
}

/// Validates and renders `root/meizel.policy.toml` (matching Python `run_policy_show`).
pub fn run_policy_show(
    root: &Path,
    as_json: bool,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let path = root.join(POLICY);
    let present = path.is_file();
    let policy = if present {
        let text = fs::read_to_string(&path).map_err(|e| format!("{POLICY}: {e}"))?;
        let (parsed, problems) = parse_policy_full(&text, false);
        if let Some(first) = problems.first() {
            return Err(format!("{POLICY}: {first}"));
        }
        parsed
    } else {
        PolicyFull::default()
    };
    let mut default_arguments = policy.default_arguments.clone();
    default_arguments.sort();
    let mut state_kinds = policy.state_kinds.clone();
    state_kinds.sort();

    if as_json {
        let mut obj = BTreeMap::new();
        if !policy.contract_edges.is_empty() {
            let paths =
                |values: Vec<String>| PyJson::Arr(values.into_iter().map(PyJson::Str).collect());
            obj.insert(
                "contract_edges".into(),
                PyJson::Arr(
                    policy
                        .contract_edges
                        .into_iter()
                        .map(|edge| {
                            PyJson::Obj(
                                [
                                    ("consumers".into(), paths(edge.consumers)),
                                    ("inputs".into(), paths(edge.inputs)),
                                ]
                                .into(),
                            )
                        })
                        .collect(),
                ),
            );
        }
        obj.insert(
            "default_arguments".to_string(),
            PyJson::Arr(default_arguments.into_iter().map(PyJson::Str).collect()),
        );
        obj.insert(
            "dynamic_attrs".to_string(),
            PyJson::Obj(
                policy
                    .dynamic_attrs
                    .into_iter()
                    .map(|(k, v)| (k, PyJson::Str(v)))
                    .collect(),
            ),
        );
        obj.insert(
            "external".to_string(),
            PyJson::Obj(
                policy
                    .external
                    .into_iter()
                    .map(|(k, v)| (k, PyJson::Str(v)))
                    .collect(),
            ),
        );
        obj.insert("listed".to_string(), nested_reasons_json(&policy.listed));
        obj.insert(
            "loads".to_string(),
            PyJson::Obj(
                policy
                    .loads
                    .into_iter()
                    .map(|(k, vs)| (k, PyJson::Arr(vs.into_iter().map(PyJson::Str).collect())))
                    .collect(),
            ),
        );
        obj.insert("named".to_string(), nested_names_json(&policy.named));
        obj.insert("present".to_string(), PyJson::Bool(present));
        obj.insert(
            "sections".to_string(),
            PyJson::Obj(
                policy
                    .sections
                    .into_iter()
                    .map(|(r, secs)| {
                        (
                            r,
                            PyJson::Obj(
                                secs.into_iter()
                                    .map(|(s, sh)| (s, PyJson::Str(sh.as_str().to_string())))
                                    .collect(),
                            ),
                        )
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "state_kinds".to_string(),
            PyJson::Arr(state_kinds.into_iter().map(PyJson::Str).collect()),
        );
        obj.insert("unless".to_string(), nested_reasons_json(&policy.unless));
        return Ok((0, vec![format_pretty(&PyJson::Obj(obj))], Vec::new()));
    }

    if !present {
        return Ok((0, vec!["(no meizel.policy.toml)".to_string()], Vec::new()));
    }
    let mut lines = Vec::new();
    for (p, r) in &policy.external {
        lines.push(format!("[external] {p} = {r}"));
    }
    for (p, r) in &policy.dynamic_attrs {
        lines.push(format!("[dynamic-attrs] {p} = {r}"));
    }
    for (p, targets) in &policy.loads {
        lines.push(format!("[loads] {p} = [{}]", targets.join(", ")));
    }
    for name in &default_arguments {
        lines.push(format!("[default-arguments] {name}"));
    }
    for (rule, secs) in &policy.sections {
        for (sec, shape) in secs {
            lines.push(format!("[sections.{rule}] {sec} = {}", shape.as_str()));
        }
    }
    for kind in &state_kinds {
        lines.push(format!("[ambient] {kind}"));
    }
    for ((rule, sec), entries) in &policy.listed {
        for (name, reason) in entries {
            lines.push(format!("[{rule}.{sec}] {name} = {reason}"));
        }
    }
    for ((rule, sec), entries) in &policy.unless {
        for (name, param) in entries {
            lines.push(format!("[{rule}.{sec} unless] {name} = unless {param}"));
        }
    }
    for ((rule, sec), names) in &policy.named {
        for name in names {
            lines.push(format!("[{rule}.{sec}] {name}"));
        }
    }
    for edge in policy.contract_edges {
        lines.push(format!(
            "[test-graph.contract-edges] {} <- {}",
            edge.consumers.join(", "),
            edge.inputs.join(", ")
        ));
    }
    if lines.is_empty() {
        lines.push("(empty policy)".to_string());
    }
    Ok((0, lines, Vec::new()))
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel policy {diff,surface}`.
pub fn run_policy(
    universe: &Universe,
    mode: &str,
    against: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    match mode {
        "diff" => Ok((0, policy_diff_lines(universe, against)?, Vec::new())),
        "surface" => {
            let before = {
                let wt = universe
                    .checkout_worktree(against)
                    .map_err(|e| e.to_string())?;
                Surface::of(&wt.universe, true)
            };
            let after = Surface::of(universe, false);
            let renames = renames_since(universe, against)?;
            let rendered = before.report(&after, &renames, against);
            let lines = rendered.split('\n').map(str::to_string).collect();
            Ok((0, lines, Vec::new()))
        }
        other => Err(format!("unknown policy mode {}", py_repr(other))),
    }
}
