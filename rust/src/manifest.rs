use std::collections::{BTreeMap, BTreeSet};

use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::debt::{self, DebtTable};
use crate::graph::{cycle_through, licensed, strongly_connected, unneeded_back_edges};
use crate::model::{
    Code, Diagnostic, FileScan, Language, OS_KINDS, PurityItem, SOURCE_EXTENSIONS,
    expand_covered_kinds, first_component, is_private_module, parent_of, py_repr, within,
};
use crate::policy::POLICY;
use crate::roles;
use crate::tables::item_reads;
use crate::universe::{MANIFEST, Universe};

const JUDGED: &[&str] = &["ratchet", "strict"];
const TOP_KEYS: &[&str] = &[
    "exports",
    "uses",
    "loads",
    "external",
    "dynamic-attrs",
    "roles",
    "purity",
    "state",
    "roots",
    debt::TABLE_KEY,
];

#[derive(Debug, Clone)]
pub struct Root {
    pub kinds: Vec<String>,
    #[allow(dead_code)]
    pub why: String,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub directory: String,
    pub exports: Vec<String>,
    pub export_set: FxHashSet<String>,
    pub uses: BTreeMap<String, Vec<String>>,
    pub loads: BTreeMap<String, Vec<String>>,
    pub external: BTreeMap<String, String>,
    pub dynamic_attrs: BTreeMap<String, String>,
    pub roles: BTreeMap<String, Vec<String>>,
    pub purity_default: Option<String>,
    pub purity: BTreeMap<String, String>,
    pub state: BTreeMap<String, Vec<String>>,
    pub roots: BTreeMap<String, Root>,
    pub debt: DebtTable,
    pub back: FxHashSet<(String, String)>,
    pub lines: Vec<String>,
    by_edge: FxHashMap<(String, String), Vec<(String, String)>>,
}

impl Manifest {
    pub fn empty(directory: String, lines: Vec<String>) -> Self {
        Self {
            directory,
            exports: Vec::new(),
            export_set: FxHashSet::default(),
            uses: BTreeMap::new(),
            loads: BTreeMap::new(),
            external: BTreeMap::new(),
            dynamic_attrs: BTreeMap::new(),
            roles: BTreeMap::new(),
            purity_default: None,
            purity: BTreeMap::new(),
            state: BTreeMap::new(),
            roots: BTreeMap::new(),
            debt: DebtTable::new(),
            back: FxHashSet::default(),
            lines,
            by_edge: FxHashMap::default(),
        }
    }

    pub fn build_edge_index(&mut self) {
        self.by_edge.clear();
        for (source, targets) in &self.uses {
            let cf_src = first_component(source).to_string();
            for target in targets {
                let ct_dst = first_component(target).to_string();
                self.by_edge
                    .entry((cf_src.clone(), ct_dst))
                    .or_default()
                    .push((source.clone(), target.clone()));
            }
        }
        self.export_set = self.exports.iter().cloned().collect();
    }

    pub fn path(&self) -> String {
        manifest_path(&self.directory)
    }

    pub fn line_of(&self, key: &str) -> usize {
        let c1 = format!("\"{key}\"");
        let c2 = format!("'{key}'");
        for (idx, text) in self.lines.iter().enumerate() {
            let stripped = text.trim_start();
            for prefix in [c1.as_str(), c2.as_str(), key] {
                if let Some(rest) = stripped.strip_prefix(prefix)
                    && rest.trim_start().starts_with('=')
                {
                    return idx + 1;
                }
            }
        }
        1
    }

    pub fn debt_line(&self, code: Code, key: &str) -> usize {
        let target_code = code.as_str();
        let mut start = None;
        for (idx, text) in self.lines.iter().enumerate() {
            let trimmed = text.trim();
            if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let parts: Vec<&str> = inner.split('.').map(str::trim).collect();
                if parts.len() == 2 && parts[0] == "debt" && parts[1] == target_code {
                    start = Some(idx);
                    break;
                }
            }
        }
        let Some(s) = start else {
            return 1;
        };
        let quoted = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
        let single = format!("'{key}'");
        for (idx, line) in self.lines.iter().enumerate().skip(s + 1) {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                break;
            }
            if trimmed.starts_with(&quoted) || trimmed.starts_with(&single) {
                return idx + 1;
            }
        }
        s + 1
    }

    pub fn licensed_kinds(&self, file: &str) -> FxHashSet<String> {
        match self.roots.get(file) {
            None => FxHashSet::default(),
            Some(root) => expand_covered_kinds(&root.kinds),
        }
    }

    pub fn graph(&self) -> BTreeMap<String, Vec<String>> {
        let mut projected: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (source, targets) in &self.uses {
            let entry = projected
                .entry(first_component(source).to_string())
                .or_default();
            for t in targets {
                let ft = first_component(t);
                if !entry.iter().any(|x| x == ft) {
                    entry.push(ft.to_string());
                }
            }
        }
        projected
    }

    pub fn covering(&self, src: &str, dst: &str) -> Vec<(String, String)> {
        let cf = first_component(src);
        let ct = first_component(dst);
        let Some(edges) = self.by_edge.get(&(cf.to_string(), ct.to_string())) else {
            return Vec::new();
        };
        if edges.len() == 1 && edges[0].0 == cf && edges[0].1 == ct {
            return edges.clone();
        }
        edges
            .iter()
            .filter(|(s, d)| (s == cf || within(src, s)) && (d == ct || within(dst, d)))
            .cloned()
            .collect()
    }

    pub fn narrowed(&self, cf: &str, ct: &str) -> Vec<(String, String)> {
        self.by_edge
            .get(&(cf.to_string(), ct.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    pub fn back_edges(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self.back.iter().cloned().collect();
        v.sort();
        v
    }

    pub fn owner_hint(&self) -> String {
        let where_ = if self.directory.is_empty() {
            "."
        } else {
            &self.directory
        };
        format!(
            "{where_} is ratchet: it carries {} recorded locality debts that must only shrink. Fix this violation rather than recording it; `python -m meizel debt record` exists for deliberate exceptions.",
            debt::total(&self.debt)
        )
    }
}

pub fn manifest_path(directory: &str) -> String {
    if directory.is_empty() {
        MANIFEST.to_string()
    } else {
        format!("{directory}/{MANIFEST}")
    }
}

fn is_source_ext(name: &str) -> bool {
    SOURCE_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
}

fn parse_one_manifest(
    universe: &Universe,
    directory: &str,
    text: &str,
    state_kinds: &[String],
) -> (Option<Manifest>, Vec<Diagnostic>) {
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mpath = manifest_path(directory);
    let doc: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            return (
                None,
                vec![Diagnostic::plain(
                    mpath,
                    1,
                    Code::ManifestSyntax,
                    format!("invalid TOML: {e}"),
                )],
            );
        }
    };
    let Some(root_tbl) = doc.as_table() else {
        return (
            None,
            vec![Diagnostic::plain(
                mpath,
                1,
                Code::ManifestSyntax,
                "invalid TOML: root must be a table",
            )],
        );
    };

    let mut m = Manifest::empty(directory.to_string(), lines);
    let mut diags = Vec::new();
    let children: FxHashSet<&str> = universe
        .children
        .get(directory)
        .map(|v| v.iter().map(|s| s.as_str()).collect())
        .unwrap_or_default();

    let report = |diags: &mut Vec<Diagnostic>, line: usize, code: Code, msg: String| {
        diags.push(Diagnostic::plain(&mpath, line, code, msg));
    };

    let is_tracked = |relative: &str| -> bool {
        if relative.is_empty() {
            return false;
        }
        let parts: Vec<&str> = relative.split('/').collect();
        if parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        {
            return false;
        }
        if parts.last() == Some(&MANIFEST) {
            return false;
        }
        let full = if directory.is_empty() {
            relative.to_string()
        } else {
            format!("{directory}/{relative}")
        };
        universe.files.contains(&full) || universe.dirs.contains(&full)
    };

    let check_child =
        |diags: &mut Vec<Diagnostic>, name: &str, where_: &str, line: usize, deep: bool| -> bool {
            if children.contains(name) || (deep && is_tracked(name)) {
                return true;
            }
            let loc = if directory.is_empty() { "." } else { directory };
            report(
                diags,
                line,
                Code::ManifestChild,
                format!(
                    "{where_}: {} is not a tracked child of {loc}",
                    py_repr(name)
                ),
            );
            false
        };

    let read_names = |diags: &mut Vec<Diagnostic>,
                      val: &toml::Value,
                      where_: &str,
                      line: usize|
     -> Vec<String> {
        let Some(arr) = val.as_array() else {
            report(
                diags,
                line,
                Code::ManifestSyntax,
                format!("{where_} must be a list of strings"),
            );
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for item in arr {
            let Some(s) = item.as_str() else {
                report(
                    diags,
                    line,
                    Code::ManifestSyntax,
                    format!("{where_} must be a list of strings"),
                );
                return Vec::new();
            };
            if !seen.insert(s.to_string()) {
                report(
                    diags,
                    line,
                    Code::ManifestDuplicate,
                    format!("{where_} lists {} twice", py_repr(s)),
                );
            } else {
                out.push(s.to_string());
            }
        }
        out
    };

    for key in root_tbl.keys() {
        if !TOP_KEYS.contains(&key.as_str()) {
            report(
                &mut diags,
                m.line_of(key),
                Code::ManifestKey,
                format!("unknown key {}", py_repr(key)),
            );
        }
    }

    // exports
    if let Some(exp_val) = root_tbl.get("exports") {
        let line = m.line_of("exports");
        for name in read_names(&mut diags, exp_val, "exports", line) {
            if is_private_module(&name) {
                report(
                    &mut diags,
                    line,
                    Code::ManifestExportPrivate,
                    format!(
                        "{} starts with an underscore and cannot be exported",
                        py_repr(&name)
                    ),
                );
            } else if check_child(&mut diags, &name, "exports", line, false) {
                m.exports.push(name);
            }
        }
    }

    // uses
    if let Some(uses_val) = root_tbl.get("uses") {
        match uses_val.as_table() {
            None => report(
                &mut diags,
                m.line_of("uses"),
                Code::ManifestSyntax,
                "[uses] must be a table".to_string(),
            ),
            Some(tbl) => {
                for (key, val) in tbl {
                    let line = m.line_of(key);
                    if check_child(&mut diags, key, "[uses]", line, true) {
                        let vals =
                            read_names(&mut diags, val, &format!("[uses] {}", py_repr(key)), line);
                        let mut kept = Vec::new();
                        for target in vals {
                            if first_component(&target) == first_component(key) {
                                report(
                                    &mut diags,
                                    line,
                                    Code::ManifestSelfEdge,
                                    format!(
                                        "{} cannot use {}: both lie under {}",
                                        py_repr(key),
                                        py_repr(&target),
                                        py_repr(first_component(key))
                                    ),
                                );
                            } else if check_child(
                                &mut diags,
                                &target,
                                &format!("[uses] {}", py_repr(key)),
                                line,
                                true,
                            ) {
                                kept.push(target);
                            }
                        }
                        m.uses.insert(key.clone(), kept);
                    }
                }
            }
        }
    }

    // loads
    if let Some(loads_val) = root_tbl.get("loads") {
        match loads_val.as_table() {
            None => report(
                &mut diags,
                m.line_of("loads"),
                Code::ManifestSyntax,
                "[loads] must be a table".to_string(),
            ),
            Some(tbl) => {
                for (key, val) in tbl {
                    let line = m.line_of(key);
                    if check_child(&mut diags, key, "[loads]", line, false) {
                        let vals =
                            read_names(&mut diags, val, &format!("[loads] {}", py_repr(key)), line);
                        if !is_source_ext(key) {
                            report(
                                &mut diags,
                                line,
                                Code::ManifestChild,
                                format!(
                                    "[loads] key {} must be a Python or TypeScript file",
                                    py_repr(key)
                                ),
                            );
                        }
                        let mut kept = Vec::new();
                        for target in vals {
                            if universe.dirs.contains(&target) {
                                kept.push(target);
                            } else {
                                report(
                                    &mut diags,
                                    line,
                                    Code::ManifestChild,
                                    format!(
                                        "[loads] {}: {} is not a tracked directory",
                                        py_repr(key),
                                        py_repr(&target)
                                    ),
                                );
                            }
                        }
                        m.loads.insert(key.clone(), kept);
                    }
                }
            }
        }
    }

    // external & dynamic-attrs
    for section in ["external", "dynamic-attrs"] {
        if let Some(val) = root_tbl.get(section) {
            let Some(tbl) = val.as_table() else {
                report(
                    &mut diags,
                    m.line_of(section),
                    Code::ManifestSyntax,
                    format!("[{section}] must be a table"),
                );
                continue;
            };
            for (key, reason) in tbl {
                let line = m.line_of(key);
                if !is_source_ext(key) {
                    report(
                        &mut diags,
                        line,
                        Code::ManifestChild,
                        format!(
                            "[{section}] key {} must be a Python or TypeScript file",
                            py_repr(key)
                        ),
                    );
                } else if !check_child(&mut diags, key, &format!("[{section}]"), line, false) {
                    continue;
                } else if let Some(s) = reason.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if section == "external" {
                        m.external.insert(key.clone(), s.to_string());
                    } else {
                        m.dynamic_attrs.insert(key.clone(), s.to_string());
                    }
                } else {
                    report(
                        &mut diags,
                        line,
                        Code::ManifestSyntax,
                        format!(
                            "[{section}] {} needs a non-empty reason string",
                            py_repr(key)
                        ),
                    );
                }
            }
        }
    }

    // roles
    if let Some(roles_val) = root_tbl.get("roles") {
        let line = m.line_of("roles");
        if !directory.is_empty() {
            report(
                &mut diags,
                line,
                Code::ManifestRoles,
                "[roles] belongs in the root manifest only".to_string(),
            );
        } else {
            let (parsed_roles, problems) = roles::check_table(roles_val);
            for (key, msg) in problems {
                report(&mut diags, m.line_of(&key), Code::ManifestRoles, msg);
            }
            let listed: BTreeSet<String> = parsed_roles
                .values()
                .flat_map(|vs| vs.iter().cloned())
                .collect();
            for name in &listed {
                if !universe.dirs.contains(name) {
                    report(
                        &mut diags,
                        m.line_of(name),
                        Code::ManifestRoles,
                        format!(
                            "role entry {} is not a tracked top-level directory",
                            py_repr(name)
                        ),
                    );
                }
            }
            let source_tops: BTreeSet<String> = universe
                .files_sorted
                .iter()
                .filter(|p| {
                    p.contains('/')
                        && (p.ends_with(".py")
                            || ((p.ends_with(".ts")
                                || p.ends_with(".tsx")
                                || p.ends_with(".mts")
                                || p.ends_with(".cts"))
                                && !p.ends_with(".d.ts")
                                && !p.ends_with(".d.mts")
                                && !p.ends_with(".d.cts")))
                })
                .map(|p| first_component(p).to_string())
                .collect();
            for name in source_tops.difference(&listed) {
                if !name.starts_with('.') {
                    report(
                        &mut diags,
                        line,
                        Code::ManifestRoles,
                        format!(
                            "top-level directory {} holds Python or TypeScript but has no role; declare it under [roles]",
                            py_repr(name)
                        ),
                    );
                }
            }
            m.roles = parsed_roles;
        }
    }

    // purity
    if let Some(pval) = root_tbl.get("purity") {
        let line = m.line_of("purity");
        if let Some(s) = pval.as_str() {
            if JUDGED.contains(&s) {
                m.purity_default = Some(s.to_string());
            } else {
                report(
                    &mut diags,
                    line,
                    Code::ManifestSyntax,
                    format!(
                        "purity must be one of {}, got {}; a directory that is not judged is [purity] \".\" = {{ mode = \"off\", why = \"...\" }}",
                        JUDGED.join(", "),
                        py_repr(s)
                    ),
                );
            }
        } else if let Some(tbl) = pval.as_table() {
            for (key, raw) in tbl {
                let kline = m.line_of(key);
                let parsed = if let Some(s) = raw.as_str() {
                    if JUDGED.contains(&s) {
                        Some(s.to_string())
                    } else if s == "off" {
                        report(
                            &mut diags,
                            kline,
                            Code::ManifestSyntax,
                            format!(
                                "[purity] {}: a file that is not judged says why: {{ mode = \"off\", why = \"...\" }}",
                                py_repr(key)
                            ),
                        );
                        None
                    } else {
                        report(
                            &mut diags,
                            kline,
                            Code::ManifestSyntax,
                            format!(
                                "[purity] {} must be one of {}, or {{ mode = \"off\", why = \"...\" }}",
                                py_repr(key),
                                JUDGED.join(", ")
                            ),
                        );
                        None
                    }
                } else if let Some(ft) = raw.as_table() {
                    if ft.len() == 2
                        && ft.get("mode").and_then(|v| v.as_str()) == Some("off")
                        && ft.contains_key("why")
                    {
                        if ft
                            .get("why")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.trim().is_empty())
                        {
                            Some("off".to_string())
                        } else {
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!(
                                    "[purity] {} must say why in a non-empty `why`",
                                    py_repr(key)
                                ),
                            );
                            None
                        }
                    } else {
                        report(
                            &mut diags,
                            kline,
                            Code::ManifestSyntax,
                            format!(
                                "[purity] {} must be one of {}, or {{ mode = \"off\", why = \"...\" }}",
                                py_repr(key),
                                JUDGED.join(", ")
                            ),
                        );
                        None
                    }
                } else {
                    report(
                        &mut diags,
                        kline,
                        Code::ManifestSyntax,
                        format!(
                            "[purity] {} must be one of {}, or {{ mode = \"off\", why = \"...\" }}",
                            py_repr(key),
                            JUDGED.join(", ")
                        ),
                    );
                    None
                };
                if let Some(level) = parsed {
                    if key == "." {
                        m.purity_default = Some(level);
                    } else if check_child(&mut diags, key, "[purity]", kline, false) {
                        m.purity.insert(key.clone(), level);
                    }
                }
            }
        } else {
            report(
                &mut diags,
                line,
                Code::ManifestSyntax,
                "purity must be a string or a table".to_string(),
            );
        }
    }

    // state
    if let Some(sval) = root_tbl.get("state") {
        match sval.as_table() {
            None => report(
                &mut diags,
                m.line_of("state"),
                Code::ManifestSyntax,
                "[state] must be a table".to_string(),
            ),
            Some(tbl) => {
                for (key, val) in tbl {
                    let kline = m.line_of(key);
                    if !is_source_ext(key) || key.contains('/') {
                        report(
                            &mut diags,
                            kline,
                            Code::ManifestChild,
                            format!(
                                "[state] key {} must be a Python or TypeScript file directly in this directory; declare a deeper one in its own directory's manifest",
                                py_repr(key)
                            ),
                        );
                    } else if check_child(&mut diags, key, "[state]", kline, false) {
                        let names = read_names(
                            &mut diags,
                            val,
                            &format!("[state] {}", py_repr(key)),
                            kline,
                        );
                        let unknown: Vec<&str> = names
                            .iter()
                            .filter(|n| !state_kinds.contains(n))
                            .map(|s| s.as_str())
                            .collect();
                        if unknown.is_empty() && !names.is_empty() {
                            m.state.insert(key.clone(), names);
                        } else {
                            let vocab = if state_kinds.is_empty() {
                                format!(
                                    "cannot name a kind: {POLICY} declares none under [ambient]"
                                )
                            } else {
                                format!("must list kinds from {}", state_kinds.join(", "))
                            };
                            let suffix = if unknown.is_empty() {
                                String::new()
                            } else {
                                format!("; unknown: {}", unknown.join(", "))
                            };
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!("[state] {} {vocab}{suffix}", py_repr(key)),
                            );
                        }
                    }
                }
            }
        }
    }

    // roots
    if let Some(rval) = root_tbl.get("roots") {
        match rval.as_table() {
            None => report(
                &mut diags,
                m.line_of("roots"),
                Code::ManifestSyntax,
                "[roots] must be a table".to_string(),
            ),
            Some(tbl) => {
                let allowed: Vec<String> = state_kinds
                    .iter()
                    .cloned()
                    .chain(OS_KINDS.iter().map(|s| (*s).to_string()))
                    .collect();
                for (key, val) in tbl {
                    let kline = m.line_of(key);
                    if !is_source_ext(key) || key.contains('/') {
                        report(
                            &mut diags,
                            kline,
                            Code::ManifestChild,
                            format!(
                                "[roots] key {} must be a Python or TypeScript file directly in this directory; declare a deeper one in its own directory's manifest",
                                py_repr(key)
                            ),
                        );
                    } else if check_child(&mut diags, key, "[roots]", kline, false) {
                        let where_ = format!("[roots] {}", py_repr(key));
                        let Some(ft) = val.as_table() else {
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!(
                                    "{where_} is `{{ kinds = [...], why = \"...\" }}`: a list of kinds carries no reason"
                                ),
                            );
                            continue;
                        };
                        let has_unknown = ft.keys().any(|k| k != "kinds" && k != "why");
                        let why = ft
                            .get("why")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .unwrap_or("");
                        if has_unknown || why.is_empty() {
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!(
                                    "{where_} is `{{ kinds = [...], why = \"...\" }}` with a non-empty why"
                                ),
                            );
                            continue;
                        }
                        let Some(kval) = ft.get("kinds") else {
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!("{where_} must be a list of strings"),
                            );
                            continue;
                        };
                        let names = read_names(&mut diags, kval, &where_, kline);
                        let unknown: Vec<&str> = names
                            .iter()
                            .filter(|n| !allowed.contains(n))
                            .map(|s| s.as_str())
                            .collect();
                        if unknown.is_empty() && !names.is_empty() {
                            m.roots.insert(
                                key.clone(),
                                Root {
                                    kinds: names,
                                    why: why.to_string(),
                                },
                            );
                        } else {
                            let vocab = format!("must list kinds from {}", allowed.join(", "));
                            let suffix = if unknown.is_empty() {
                                String::new()
                            } else {
                                format!("; unknown: {}", unknown.join(", "))
                            };
                            report(
                                &mut diags,
                                kline,
                                Code::ManifestSyntax,
                                format!("{where_} {vocab}{suffix}"),
                            );
                        }
                    }
                }
            }
        }
    }

    // debt
    if let Some(dval) = root_tbl.get(debt::TABLE_KEY) {
        let dline = m.line_of(debt::TABLE_KEY);
        let mut debt_msgs = Vec::new();
        m.debt = debt::parse_debt(dval, &mut |msg| debt_msgs.push(msg));
        for msg in debt_msgs {
            report(&mut diags, dline, Code::ManifestDebt, msg);
        }
        if let Some(cycles) = m.debt.get(&Code::CycleEdge) {
            for k in cycles.keys() {
                m.back.insert(debt::local_edge(k));
            }
        }
    }

    m.build_edge_index();

    // check_cycles
    let uses_graph = m.graph();
    let back = m.back_edges();
    let carried: FxHashSet<(String, String)> = back.iter().cloned().collect();
    let mut base: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (src, targets) in &uses_graph {
        let kept: Vec<String> = targets
            .iter()
            .filter(|t| !carried.contains(&(src.clone(), (*t).clone())))
            .cloned()
            .collect();
        base.insert(src.clone(), kept);
    }
    let hint = if m.debt.is_empty() {
        Vec::new()
    } else {
        vec![m.owner_hint()]
    };
    for comp in strongly_connected(&base) {
        let cycle = cycle_through(&base, &comp);
        let line = cycle.first().map(|s| m.line_of(s)).unwrap_or(1);
        diags.push(Diagnostic::with_hints(
            &mpath,
            line,
            Code::ManifestCycle,
            format!("cycle in the local graph: {}", cycle.join(" -> ")),
            hint.clone(),
        ));
    }
    for (src, dst) in unneeded_back_edges(&uses_graph, &back) {
        let in_uses = uses_graph
            .get(&src)
            .is_some_and(|targets| targets.iter().any(|t| t == &dst));
        let reason = if in_uses {
            "closes no cycle any more"
        } else {
            "is no longer declared"
        };
        let key = m
            .debt
            .get(&Code::CycleEdge)
            .and_then(|rows| {
                rows.keys()
                    .find(|k| debt::local_edge(k) == (src.clone(), dst.clone()))
            })
            .cloned()
            .unwrap_or_default();
        diags.push(Diagnostic::with_hints(
            &mpath,
            m.debt_line(Code::CycleEdge, &key),
            Code::DebtPaid,
            format!("cycle-edge debt for {src} -> {dst} is recorded but the edge {reason}"),
            vec!["run `python -m meizel debt prune` to remove it".to_string()],
        ));
    }

    (Some(m), diags)
}

pub fn load_manifests(
    universe: &Universe,
    state_kinds: &[String],
) -> (BTreeMap<String, Manifest>, Vec<Diagnostic>) {
    let results: Vec<(String, Option<Manifest>, Vec<Diagnostic>)> = universe
        .manifest_dirs
        .par_iter()
        .map(|directory| {
            let path = manifest_path(directory);
            let text = universe.load_text(&path).unwrap_or_default();
            let (m, d) = parse_one_manifest(universe, directory, &text, state_kinds);
            (directory.clone(), m, d)
        })
        .collect();

    let mut manifests = BTreeMap::new();
    let mut diagnostics = Vec::new();
    for (dir, m, d) in results {
        if let Some(manifest) = m {
            manifests.insert(dir, manifest);
        }
        diagnostics.extend(d);
    }
    (manifests, diagnostics)
}

pub fn is_manifest_test_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    let name = *parts.last().unwrap_or(&"");
    let has_test_dir = parts[..parts.len().saturating_sub(1)]
        .iter()
        .any(|p| *p == "tests" || *p == "test-support");
    has_test_dir
        || name == "conftest.py"
        || name.starts_with("test_")
        || name.ends_with("_test.py")
        || name.ends_with(".test.ts")
        || name.ends_with(".test.tsx")
        || name.ends_with(".spec.ts")
        || name.ends_with(".spec.tsx")
        || name.ends_with("-mock.ts")
        || name.ends_with("-mock.tsx")
        || name.ends_with(".test.mts")
        || name.ends_with(".test.cts")
        || name.ends_with(".spec.mts")
        || name.ends_with(".spec.cts")
        || name.ends_with("-mock.mts")
        || name.ends_with("-mock.cts")
}

pub fn effective_purity(
    path: &str,
    manifests: &BTreeMap<String, Manifest>,
    include_tests: bool,
) -> String {
    let is_test = !include_tests && is_manifest_test_path(path);
    let mut directory = parent_of(path);
    loop {
        let rel = if directory.is_empty() {
            path
        } else {
            &path[directory.len() + 1..]
        };
        let child = first_component(rel);
        if let Some(manifest) = manifests.get(directory) {
            if let Some(mode) = manifest.purity.get(child)
                && (!is_test || child == rel || child == "tests" || child == "test-support")
            {
                return mode.clone();
            }
            if let Some(ref mode) = manifest.purity_default {
                let dir_name = directory.rsplit('/').next().unwrap_or(directory);
                if !is_test || dir_name == "tests" || dir_name == "test-support" {
                    return mode.clone();
                }
            }
        }
        if directory.is_empty() {
            break;
        }
        directory = parent_of(directory);
    }
    "off".to_string()
}

pub fn unlicensed(manifests: &BTreeMap<String, Manifest>, scan: &FileScan) -> Vec<PurityItem> {
    let (owner, name) = match scan.path.rsplit_once('/') {
        Some((o, n)) => (o, n),
        None => ("", scan.path.as_str()),
    };
    let allowed = manifests
        .get(owner)
        .map(|m| m.licensed_kinds(name))
        .unwrap_or_default();
    if allowed.is_empty() {
        return scan.purity.clone();
    }
    scan.purity
        .iter()
        .filter(|item| {
            if item.code != Code::ImpureCall {
                return true;
            }
            let reads = item_reads(Language::Python, item);
            let is_ts = matches!(scan.language, Language::TypeScript);
            let effective_reads = if is_ts {
                crate::model::ItemReads::default()
            } else {
                reads
            };
            licensed(&allowed, &scan.ambient, item, &effective_reads).is_empty()
        })
        .cloned()
        .collect()
}
