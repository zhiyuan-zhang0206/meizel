use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPattern, Declaration, ExportDefaultDeclarationKind, Expression, Statement,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use regex::Regex;
use ruff_python_ast as ast;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_parser::parse_module;
use ruff_source_file::LineIndex;
use ruff_text_size::Ranged;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

use crate::cmd_policy::{POLICY, parse_policy_full, policy_diff_lines, renames_since};
use crate::debt::{
    DebtEntry, DebtTable, TABLE_KEY, UNREVIEWED, file_key, local_edge, parse_debt, read_entry,
    total, unowned, unreviewed, without_until,
};
use crate::engine::{self, Analysis};
use crate::graph::{reachable, unneeded_back_edges};
use crate::ledger;
use crate::manifest::{Manifest, load_manifests, manifest_path};
use crate::model::{
    Code, DOOR_FILES, Diagnostic, FileScan, Language, SOURCE_EXTENSIONS, Sources, first_component,
    is_private_module, is_test_path, parent_of, py_repr, within,
};
use crate::policy::{Policy, check_policy, load_policy};
use crate::py_judge::{python_rules, python_sources};
use crate::py_resolve::{PythonModules, ScopeArena, dotted_chain};
use crate::py_scanner::{ScannerShared, scan_python_source};
use crate::roles::{check_roles, read_roles, select_packages};
use crate::rule::type_cast_diagnostics;
use crate::rule::{
    Projection, ambient_diagnostics, any_collaborator_diagnostics, approval_problems,
    declared_sites, in_ambient_scope, judge_facts, patch_diagnostics, project_pair,
    purity_diagnostics, source_diagnostics, stale_edges, stale_exports, stale_sites,
};
use crate::ts_config::{load_ts_config, typescript_files};
use crate::ts_scanner::scan_typescript_files;
use crate::universe::{MANIFEST, Universe};

pub enum DebtCmd {
    Summary {
        as_json: bool,
        unowned: bool,
    },
    Record {
        paths: Vec<String>,
        owner: String,
        until: String,
    },
    Prune,
    Resolve {
        paths: Vec<String>,
    },
    Carry {
        rename_target: Vec<String>,
        move_symbol: Vec<String>,
        base: Option<String>,
    },
    Sites {
        code: String,
        target_prefix: Vec<String>,
        as_json: bool,
        paths: Vec<String>,
    },
    Propagation {
        top: usize,
    },
    Approved {
        as_json: bool,
    },
    Diff {
        against: String,
        on_growth: String,
        by_target: bool,
        target_prefix: Vec<String>,
        depth: usize,
        symbol_moves_file: Option<String>,
        waive_if_changed: Vec<String>,
    },
}

const SEPARATOR: &str = " -> ";
const OTHER_GROUP: &str = "(other)";
const DEBT_ROWS: usize = 5;
const SUMMARY_BASIS: &str =
    "recorded manifest debt only; no source, semantic purity, or test-resource analysis";
const GROWTH_GUIDE: &str = "The baseline records exceptions this repository accepted, so it may only shrink: a baseline that grows turns the rules it covers into suggestions and hands the next author a violation presented as allowed. Pay the violation down; record it only when the exception is deliberate and the change explains it. `python -m meizel debt diff --by-target` shows what moved per target and `python -m meizel debt sites --code <code>` shows where it sits. See meizel/docs/checker/debt/debt.md and meizel/docs/checker/debt/diff.md.";
const RESTORED_WHY: &str = "restored from a historical registry that recorded no reason";
const ROLE_MARKER: &str = "meizel:roles";
const ROLE_TEXT_SUFFIXES: &[&str] = &[".py", ".toml", ".yaml", ".yml", ".sh"];
const SYMBOL_EXTENSIONS: &[&str] = &[".py", ".ts", ".tsx", ".mts", ".cts"];

const PATCH_CODES: &[Code] = &[
    Code::FirstPartyPatch,
    Code::StdlibPatch,
    Code::ThirdPartyPatch,
    Code::EnvPatch,
    Code::UnresolvedPatch,
    Code::PatchRaisingFalse,
    Code::TestSubclassOverride,
];

const UNREADABLE_CODES: &[Code] = &[
    Code::ManifestSyntax,
    Code::ManifestKey,
    Code::ManifestChild,
    Code::ManifestDuplicate,
    Code::ManifestDebt,
    Code::ManifestRoles,
    Code::PolicySyntax,
];

type Baselines = BTreeMap<String, DebtTable>;
type Recorded = BTreeMap<String, BTreeMap<String, BTreeMap<String, usize>>>;
type Tally = BTreeMap<(String, Code, String), Vec<Diagnostic>>;

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel debt ...`.
pub fn run_debt(
    universe: &Universe,
    base: &Path,
    cmd: &DebtCmd,
    today: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    match cmd {
        DebtCmd::Summary { as_json, unowned } => {
            let text = summarize(universe, *as_json, *unowned)?;
            Ok((
                0,
                text.split('\n').map(str::to_string).collect(),
                Vec::new(),
            ))
        }
        DebtCmd::Propagation { top } => {
            let analysis = engine::analyze(universe, None)?;
            let rendered = run_propagation(universe, &analysis, *top);
            Ok((
                0,
                rendered.split('\n').map(str::to_string).collect(),
                Vec::new(),
            ))
        }
        DebtCmd::Prune => {
            let lines = prune_debt(universe, None)?;
            Ok((0, lines, Vec::new()))
        }
        DebtCmd::Sites {
            code,
            target_prefix,
            as_json,
            paths,
        } => {
            let found = list_sites(universe, code, target_prefix, paths)?;
            let rendered = format_sites(&found, *as_json)?;
            Ok((
                0,
                rendered.split('\n').map(str::to_string).collect(),
                Vec::new(),
            ))
        }
        DebtCmd::Approved { as_json } => {
            let found = list_approved(universe)?;
            let rendered = format_approved(&found, *as_json)?;
            Ok((
                0,
                rendered.split('\n').map(str::to_string).collect(),
                Vec::new(),
            ))
        }
        DebtCmd::Resolve { paths } => {
            let lines = resolve_conflicts_cmd(universe, paths)?;
            Ok((0, lines, Vec::new()))
        }
        DebtCmd::Record {
            paths,
            owner,
            until,
        } => run_record(universe, paths, owner, until, today),
        DebtCmd::Carry {
            rename_target,
            move_symbol,
            base: carry_base,
        } => run_carry(universe, carry_base.as_deref(), rename_target, move_symbol),
        DebtCmd::Diff {
            against,
            on_growth,
            by_target,
            target_prefix,
            depth,
            symbol_moves_file,
            waive_if_changed,
        } => run_diff(
            universe,
            base,
            against,
            on_growth,
            *by_target,
            target_prefix,
            *depth,
            symbol_moves_file.as_deref(),
            waive_if_changed,
        ),
    }
}

// ---------------------------------------------------------------------------
// Generic helpers
// ---------------------------------------------------------------------------

fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn within_any(path: &str, targets: &[String]) -> bool {
    targets.iter().any(|t| t.is_empty() || within(path, t))
}

fn join_owner(owner: &str, path: &str) -> String {
    if owner.is_empty() {
        path.to_string()
    } else {
        format!("{owner}/{path}")
    }
}

fn default_base(universe: &Universe) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(&universe.root)
        .args(["merge-base", "HEAD", "origin/main"])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() { "HEAD".to_string() } else { s }
        }
        _ => "HEAD".to_string(),
    }
}

fn manifest_text_or_empty(root: &Path, owner: &str) -> String {
    fs::read_to_string(root.join(manifest_path(owner))).unwrap_or_default()
}

fn is_source_candidate(path: &str) -> bool {
    path.ends_with(".py")
        || ((path.ends_with(".ts")
            || path.ends_with(".tsx")
            || path.ends_with(".mts")
            || path.ends_with(".cts"))
            && !path.ends_with(".d.ts")
            && !path.ends_with(".d.mts")
            && !path.ends_with(".d.cts"))
}

fn is_py_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn has_file(root: &Path, rel: &str) -> bool {
    root.join(rel).is_file()
}

fn load_bytes(root: &Path, rel: &str) -> Result<Vec<u8>, String> {
    fs::read(root.join(rel)).map_err(|e| format!("{rel}: cannot read: {e}"))
}

fn git_show_bytes(universe: &Universe, git_ref: &str, rel: &str) -> Result<Vec<u8>, String> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref}: not a git ref"));
    }
    let spec = format!("{git_ref}:{rel}");
    universe
        .run_git(&["show", &spec])
        .map_err(|e| e.to_string())
}

fn stage_all(universe: &Universe) -> Result<(), String> {
    universe
        .run_git(&["add", "-A"])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn created_notice(created: &[String]) -> Option<String> {
    if created.is_empty() {
        return None;
    }
    let noun = if created.len() == 1 {
        "manifest"
    } else {
        "manifests"
    };
    let pron = if created.len() == 1 { "it" } else { "them" };
    Some(format!(
        "meizel: {} {noun} created; stage {pron} with git add, because check reads tracked files only",
        created.len()
    ))
}

fn tally(diagnostics: &[Diagnostic]) -> Tally {
    let mut groups: Tally = BTreeMap::new();
    for d in diagnostics {
        if let Some(ref dk) = d.debt {
            groups
                .entry((dk.owner.clone(), d.code, dk.key.clone()))
                .or_default()
                .push(d.clone());
        }
    }
    groups
}

fn refuse_malformed(diagnostics: &[Diagnostic], action: &str) -> Result<(), String> {
    let malformed: Vec<String> = diagnostics
        .iter()
        .filter(|d| d.code == Code::ManifestDebt)
        .take(5)
        .map(Diagnostic::render)
        .collect();
    if !malformed.is_empty() {
        return Err(format!(
            "cannot {action} while a baseline is malformed:\n{}",
            malformed.join("\n")
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Debt TOML serialization and comment-preserving rewriting
// ---------------------------------------------------------------------------

fn entry_to_toml(entry: &DebtEntry) -> toml::Value {
    if entry.owner.is_empty() && entry.until.is_empty() {
        return toml::Value::Integer(entry.count as i64);
    }
    let mut tbl = toml::map::Map::new();
    tbl.insert(
        "count".to_string(),
        toml::Value::Integer(entry.count as i64),
    );
    if !entry.owner.is_empty() {
        tbl.insert(
            "owner".to_string(),
            toml::Value::String(entry.owner.clone()),
        );
    }
    if !entry.until.is_empty() {
        tbl.insert(
            "until".to_string(),
            toml::Value::String(entry.until.clone()),
        );
    }
    toml::Value::Table(tbl)
}

fn render_entry(entry: &DebtEntry) -> String {
    if entry.owner.is_empty() && entry.until.is_empty() {
        return entry.count.to_string();
    }
    let mut fields = vec![format!("count = {}", entry.count)];
    if !entry.owner.is_empty() {
        let q =
            serde_json::to_string(&entry.owner).unwrap_or_else(|_| format!("\"{}\"", entry.owner));
        fields.push(format!("owner = {q}"));
    }
    if !entry.until.is_empty() {
        let q =
            serde_json::to_string(&entry.until).unwrap_or_else(|_| format!("\"{}\"", entry.until));
        fields.push(format!("until = {q}"));
    }
    format!("{{ {} }}", fields.join(", "))
}

fn render_row(key: &str, entry: &DebtEntry) -> String {
    let q = serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""));
    format!("{q} = {}", render_entry(entry))
}

fn render_debt(table: &DebtTable) -> String {
    let mut blocks = Vec::new();
    for (&code, rows) in table {
        if rows.is_empty() {
            continue;
        }
        let mut lines = vec![format!("[debt.{}]", code.as_str())];
        for (key, entry) in rows {
            lines.push(render_row(key, entry));
        }
        blocks.push(lines.join("\n"));
    }
    if blocks.is_empty() {
        String::new()
    } else {
        format!("{}\n", blocks.join("\n\n"))
    }
}

fn trim_blank_lines(lines: &[String]) -> Vec<String> {
    let Some(first) = lines.iter().position(|l| !l.trim().is_empty()) else {
        return Vec::new();
    };
    let last = lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .unwrap_or(first);
    lines[first..=last].to_vec()
}

struct WrittenSection {
    names: Vec<String>,
    above: BTreeMap<String, Vec<String>>,
    rows: BTreeMap<String, Vec<(String, Vec<String>)>>,
    tail: Vec<String>,
}

fn debt_span(lines: &[&str]) -> Option<(usize, usize)> {
    let debt_header = Regex::new(r"^\s*\[\s*debt\s*(?:\.[^\]]*)?\]\s*(?:#.*)?$").ok()?;
    let any_header = Regex::new(r"^\s*\[[^\]]*\]\s*(?:#.*)?$").ok()?;
    let start = lines.iter().position(|l| debt_header.is_match(l))?;
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, l)| any_header.is_match(l) && !debt_header.is_match(l))
        .map_or(lines.len(), |(i, _)| i);
    Some((start, end))
}

fn read_written_section(section: &[&str]) -> WrittenSection {
    let debt_code = Regex::new(r"^\s*\[\s*debt\s*\.\s*([^\]]*?)\s*\]").unwrap();
    let debt_row = Regex::new(r#"^\s*("(?:[^"\\]|\\.)*")\s*="#).unwrap();
    let comment = Regex::new(r"^\s*#").unwrap();
    let mut names = Vec::new();
    let mut above = BTreeMap::new();
    let mut rows: BTreeMap<String, Vec<(String, Vec<String>)>> = BTreeMap::new();
    let mut pending: Vec<String> = Vec::new();
    let mut current_name = String::new();
    for line in section {
        if let Some(cap) = debt_code.captures(line) {
            current_name = cap[1].to_string();
            if !names.contains(&current_name) {
                names.push(current_name.clone());
            }
            above.insert(current_name.clone(), trim_blank_lines(&pending));
            pending.clear();
        } else if !current_name.is_empty()
            && let Some(cap) = debt_row.captures(line)
        {
            if let Ok(key) = serde_json::from_str::<String>(&cap[1]) {
                let entry_rows = rows.entry(current_name.clone()).or_default();
                let comments = trim_blank_lines(&pending);
                if let Some(existing) = entry_rows.iter_mut().find(|(k, _)| k == &key) {
                    existing.1 = comments;
                } else {
                    entry_rows.push((key, comments));
                }
            }
            pending.clear();
        } else if comment.is_match(line) || line.trim().is_empty() {
            pending.push(line.trim_end().to_string());
        }
    }
    WrittenSection {
        names,
        above,
        rows,
        tail: trim_blank_lines(&pending),
    }
}

fn entries_named<'a>(table: &'a DebtTable, name: &str) -> Option<&'a BTreeMap<String, DebtEntry>> {
    table
        .iter()
        .find(|(code, rows)| code.as_str() == name && !rows.is_empty())
        .map(|(_, rows)| rows)
}

fn table_block(
    name: &str,
    entries: &BTreeMap<String, DebtEntry>,
    written_rows: &[(String, Vec<String>)],
    lead: &[String],
) -> Vec<String> {
    let mut kept = lead.to_vec();
    kept.push(format!("[debt.{name}]"));
    for (key, entry) in entries {
        if let Some((_, comments)) = written_rows.iter().find(|(k, _)| k == key) {
            kept.extend(comments.iter().cloned());
        }
        kept.push(render_row(key, entry));
    }
    let dropped: Vec<String> = written_rows
        .iter()
        .filter(|(k, _)| !entries.contains_key(k))
        .flat_map(|(_, comments)| comments.iter().cloned())
        .collect();
    if !dropped.is_empty() {
        kept.push(String::new());
        kept.extend(dropped);
    }
    kept
}

fn rewrite_debt_section(section: &[&str], table: &DebtTable) -> Vec<String> {
    let written = read_written_section(section);
    let mut blocks = Vec::new();
    let empty_rows: Vec<(String, Vec<String>)> = Vec::new();
    let empty_lead: Vec<String> = Vec::new();
    for name in &written.names {
        let lead = written.above.get(name).unwrap_or(&empty_lead);
        let rows = written.rows.get(name).unwrap_or(&empty_rows);
        let block = match entries_named(table, name) {
            None => {
                let mut b = lead.clone();
                for (_, comments) in rows {
                    b.extend(comments.iter().cloned());
                }
                b
            }
            Some(entries) => table_block(name, entries, rows, lead),
        };
        if !block.is_empty() {
            blocks.push(block.join("\n"));
        }
    }
    let written_set: BTreeSet<&str> = written.names.iter().map(String::as_str).collect();
    for (&code, entries) in table {
        let name = code.as_str();
        if !written_set.contains(name) && !entries.is_empty() {
            blocks.push(table_block(name, entries, &empty_rows, &empty_lead).join("\n"));
        }
    }
    if !written.tail.is_empty() {
        blocks.push(written.tail.join("\n"));
    }
    if blocks.is_empty() {
        Vec::new()
    } else {
        blocks.join("\n\n").lines().map(str::to_string).collect()
    }
}

fn set_debt(text: &str, table: &DebtTable) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let Some((start, end)) = debt_span(&lines) else {
        let debt = render_debt(table);
        let body = text.trim_end_matches('\n');
        if debt.is_empty() {
            return if body.is_empty() {
                String::new()
            } else {
                format!("{body}\n")
            };
        }
        return if body.is_empty() {
            debt
        } else {
            format!("{body}\n\n{debt}")
        };
    };
    let section = rewrite_debt_section(&lines[start..end], table);
    let mut merged: Vec<String> = lines[..start].iter().map(|s| (*s).to_string()).collect();
    merged.extend(section.iter().cloned());
    if !section.is_empty() && end < lines.len() && lines[end - 1].trim().is_empty() {
        merged.push(String::new());
    }
    merged.extend(lines[end..].iter().map(|s| (*s).to_string()));
    while merged.last().is_some_and(|l| l.trim().is_empty()) {
        merged.pop();
    }
    if merged.is_empty() {
        String::new()
    } else {
        format!("{}\n", merged.join("\n"))
    }
}

fn parse_baseline_text(text: &str, where_: &str) -> Result<DebtTable, String> {
    let doc: toml::Value =
        toml::from_str(text).map_err(|e| format!("{where_}: invalid TOML: {e}"))?;
    let Some(tbl) = doc.as_table() else {
        return Err(format!("{where_}: invalid TOML: root must be a table"));
    };
    let Some(debt_val) = tbl.get(TABLE_KEY) else {
        return Ok(DebtTable::new());
    };
    let mut problems = Vec::new();
    let table = parse_debt(debt_val, &mut |msg| problems.push(msg));
    if !problems.is_empty() {
        return Err(format!("{where_}: {}", problems.join("; ")));
    }
    Ok(table)
}

fn read_baselines(universe: &Universe) -> Result<Baselines, String> {
    let mut found = Baselines::new();
    for dir in &universe.manifest_dirs {
        let path = manifest_path(dir);
        let raw = universe
            .load_text(&path)
            .map_err(|e| format!("{path}: cannot read: {e}"))?;
        let table = parse_baseline_text(&raw, &path)?;
        if !table.is_empty() {
            found.insert(dir.clone(), table);
        }
    }
    Ok(found)
}

fn write_baseline(
    universe: &Universe,
    owner: &str,
    table: &DebtTable,
) -> Result<Option<String>, String> {
    let rel = manifest_path(owner);
    let path = universe.root.join(&rel);
    let before = manifest_text_or_empty(&universe.root, owner);
    let after = set_debt(&before, table);
    if after == before {
        return Ok(None);
    }
    let mut expected = toml::map::Map::new();
    for (&code, rows) in table {
        if rows.is_empty() {
            continue;
        }
        let mut inner = toml::map::Map::new();
        for (key, entry) in rows {
            inner.insert(key.clone(), entry_to_toml(entry));
        }
        expected.insert(code.as_str().to_string(), toml::Value::Table(inner));
    }
    let parsed: toml::Value = toml::from_str(&after)
        .map_err(|_| format!("{rel}: the [debt] tables cannot be rewritten; edit by hand"))?;
    let got = parsed
        .as_table()
        .and_then(|t| t.get(TABLE_KEY))
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    if got != expected {
        return Err(format!(
            "{rel}: the [debt] tables cannot be rewritten; edit by hand"
        ));
    }
    if after.trim().is_empty() {
        let deletes = vec![path];
        universe
            .apply_writes(&BTreeMap::new(), &deletes)
            .map_err(|e| format!("{rel}: {e}"))?;
    } else {
        let mut writes = BTreeMap::new();
        writes.insert(path, after);
        universe
            .apply_writes(&writes, &[])
            .map_err(|e| format!("{rel}: {e}"))?;
    }
    Ok(Some(rel))
}

// ---------------------------------------------------------------------------
// Summary (`meizel debt`)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SummaryCounts {
    entries: usize,
    occurrences: usize,
}

#[derive(Serialize)]
struct SummaryTop {
    by_code: BTreeMap<String, usize>,
    ratchet_directories: usize,
    total: usize,
    unowned: usize,
    unowned_entries: usize,
}

#[derive(Serialize)]
struct SummaryDirectories {
    ratchet: usize,
    strict: usize,
}

#[derive(Serialize)]
struct SummaryReport {
    basis: &'static str,
    by_code: BTreeMap<String, usize>,
    by_top_level: BTreeMap<String, SummaryTop>,
    directories: SummaryDirectories,
    total: usize,
    unowned: SummaryCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    unowned_list: Option<Vec<String>>,
    unreviewed: SummaryCounts,
    unstated: SummaryCounts,
}

fn top_level_name(dir: &str) -> &str {
    if dir.is_empty() {
        "."
    } else {
        first_component(dir)
    }
}

fn judged_directories(universe: &Universe) -> BTreeSet<String> {
    let mut judged = BTreeSet::new();
    for path in &universe.files_sorted {
        if !is_source_candidate(path) {
            continue;
        }
        let mut dir = parent_of(path);
        loop {
            judged.insert(dir.to_string());
            if dir.is_empty() {
                break;
            }
            dir = parent_of(dir);
        }
    }
    judged
}

fn summarize(universe: &Universe, as_json: bool, unowned_list: bool) -> Result<String, String> {
    let baselines = read_baselines(universe)?;
    let mut tops: BTreeMap<String, SummaryTop> = BTreeMap::new();
    let mut by_code: BTreeMap<String, usize> = BTreeMap::new();
    let mut grand_total = 0usize;
    let (mut unowned_entries, mut unowned_occ) = (0usize, 0usize);
    let (mut unstated_entries, mut unstated_occ) = (0usize, 0usize);
    let (mut unrev_entries, mut unrev_occ) = (0usize, 0usize);

    for (dir, table) in &baselines {
        let t = total(table);
        grand_total += t;
        let (ue, uo) = unowned(table);
        unowned_entries += ue;
        unowned_occ += uo;
        let (se, so) = without_until(table);
        unstated_entries += se;
        unstated_occ += so;
        let (re, ro) = unreviewed(table);
        unrev_entries += re;
        unrev_occ += ro;

        let top = tops
            .entry(top_level_name(dir).to_string())
            .or_insert_with(|| SummaryTop {
                by_code: BTreeMap::new(),
                ratchet_directories: 0,
                total: 0,
                unowned: 0,
                unowned_entries: 0,
            });
        top.total += t;
        top.ratchet_directories += 1;
        top.unowned_entries += ue;
        top.unowned += uo;
        for (&code, rows) in table {
            let sum: usize = rows.values().map(|e| e.count).sum();
            *top.by_code.entry(code.as_str().to_string()).or_insert(0) += sum;
            *by_code.entry(code.as_str().to_string()).or_insert(0) += sum;
        }
    }

    let judged = judged_directories(universe);
    let strict = judged
        .iter()
        .filter(|d| !baselines.contains_key(*d))
        .count();
    let list = if unowned_list {
        let mut lines = Vec::new();
        for (dir, table) in &baselines {
            for (&code, rows) in table {
                for (key, entry) in rows {
                    if entry.owner.is_empty() {
                        lines.push(format!(
                            "{}: {} {key} ({})",
                            manifest_path(dir),
                            code.as_str(),
                            entry.count
                        ));
                    }
                }
            }
        }
        Some(lines)
    } else {
        None
    };

    let report = SummaryReport {
        basis: SUMMARY_BASIS,
        by_code,
        by_top_level: tops,
        directories: SummaryDirectories {
            ratchet: baselines.len(),
            strict,
        },
        total: grand_total,
        unowned: SummaryCounts {
            entries: unowned_entries,
            occurrences: unowned_occ,
        },
        unowned_list: list,
        unreviewed: SummaryCounts {
            entries: unrev_entries,
            occurrences: unrev_occ,
        },
        unstated: SummaryCounts {
            entries: unstated_entries,
            occurrences: unstated_occ,
        },
    };

    if as_json {
        return serde_json::to_string_pretty(&report).map_err(|e| e.to_string());
    }

    let mut lines = vec![
        format!(
            "meizel debt: {} in {} with recorded debt ({} without recorded debt)",
            counted(
                report.total,
                "recorded locality debt",
                "recorded locality debts"
            ),
            counted(report.directories.ratchet, "directory", "directories"),
            counted(report.directories.strict, "directory", "directories"),
        ),
        report.basis.to_string(),
        String::new(),
        if report.unowned.entries == 0 {
            "every recorded debt names an owner".to_string()
        } else {
            format!(
                "{} {} no owner ({}); `meizel debt --unowned` lists them",
                counted(report.unowned.entries, "recorded debt", "recorded debts"),
                if report.unowned.entries == 1 {
                    "names"
                } else {
                    "name"
                },
                counted(report.unowned.occurrences, "occurrence", "occurrences")
            )
        },
        if report.unstated.entries == 0 {
            "every recorded debt states an exit condition".to_string()
        } else {
            format!(
                "{} {} no exit condition (no `until`) ({})",
                counted(report.unstated.entries, "recorded debt", "recorded debts"),
                if report.unstated.entries == 1 {
                    "states"
                } else {
                    "state"
                },
                counted(report.unstated.occurrences, "occurrence", "occurrences")
            )
        },
        if report.unreviewed.entries == 0 {
            "every stated exit condition has been read".to_string()
        } else {
            format!(
                "{} {} an unreviewed exit condition ({})",
                counted(report.unreviewed.entries, "recorded debt", "recorded debts"),
                if report.unreviewed.entries == 1 {
                    "carries"
                } else {
                    "carry"
                },
                counted(report.unreviewed.occurrences, "occurrence", "occurrences")
            )
        },
        String::new(),
        "by code:".to_string(),
    ];
    for (code, count) in &report.by_code {
        lines.push(format!("  {code:<20}{count:>8}"));
    }
    lines.push(String::new());
    lines.push("by top-level directory:".to_string());
    let mut ranked: Vec<(&String, &SummaryTop)> = report.by_top_level.iter().collect();
    ranked.sort_by(|a, b| b.1.total.cmp(&a.1.total).then_with(|| a.0.cmp(b.0)));
    for (name, top) in ranked {
        lines.push(format!(
            "  {name:<20}{:>8}  in {}",
            top.total,
            counted(top.ratchet_directories, "directory", "directories")
        ));
    }
    if let Some(ref listed) = report.unowned_list
        && !listed.is_empty()
    {
        lines.push(String::new());
        lines.push("recorded debts with no owner:".to_string());
        lines.extend(listed.iter().cloned());
    }
    Ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// Record & Prune
// ---------------------------------------------------------------------------

struct Naming<'a> {
    owner: &'a str,
    until: &'a str,
    today: &'a str,
}

fn unreviewed_placeholder(naming: &Naming<'_>) -> String {
    let who = if naming.owner.is_empty() {
        "an unnamed lane"
    } else {
        naming.owner
    };
    if naming.today.is_empty() {
        format!("{UNREVIEWED} recorded by {who}")
    } else {
        format!("{UNREVIEWED} recorded by {who} on {}", naming.today)
    }
}

fn named_entry(entry: DebtEntry, naming: &Naming<'_>) -> DebtEntry {
    DebtEntry {
        count: entry.count,
        owner: if entry.owner.is_empty() {
            naming.owner.to_string()
        } else {
            entry.owner
        },
        until: if entry.until.is_empty() {
            if naming.until.is_empty() {
                unreviewed_placeholder(naming)
            } else {
                naming.until.to_string()
            }
        } else {
            entry.until
        },
    }
}

fn raised_entry(entry: Option<&DebtEntry>, count: usize) -> DebtEntry {
    match entry {
        None => DebtEntry {
            count,
            owner: String::new(),
            until: String::new(),
        },
        Some(e) => DebtEntry {
            count: e.count.max(count),
            owner: e.owner.clone(),
            until: e.until.clone(),
        },
    }
}

fn lowered_entry(entry: &DebtEntry, found: usize) -> DebtEntry {
    DebtEntry {
        count: entry.count.min(found),
        owner: entry.owner.clone(),
        until: entry.until.clone(),
    }
}

fn feedback_edges(graph: &BTreeMap<String, Vec<String>>) -> Vec<(String, String)> {
    let mut successors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (src, targets) in graph {
        let entry = successors.entry(src.clone()).or_default();
        for t in targets {
            entry.insert(t.clone());
        }
    }
    let all_targets: Vec<String> = successors
        .values()
        .flat_map(|vs| vs.iter().cloned())
        .collect();
    for t in all_targets {
        successors.entry(t).or_default();
    }
    let mut predecessors: BTreeMap<String, BTreeSet<String>> = successors
        .keys()
        .map(|k| (k.clone(), BTreeSet::new()))
        .collect();
    for (src, targets) in &successors {
        for dst in targets {
            predecessors
                .entry(dst.clone())
                .or_default()
                .insert(src.clone());
        }
    }
    let mut head = Vec::new();
    let mut tail = Vec::new();
    while !successors.is_empty() {
        let ordered: Vec<String> = successors.keys().cloned().collect();
        let sink = ordered.iter().find(|n| successors[*n].is_empty()).cloned();
        let source = ordered
            .iter()
            .find(|n| predecessors[*n].is_empty())
            .cloned();
        let chosen = if let Some(s) = sink {
            tail.push(s.clone());
            s
        } else if let Some(s) = source {
            head.push(s.clone());
            s
        } else {
            let mut best = ordered[0].clone();
            let mut best_score =
                successors[&best].len() as isize - predecessors[&best].len() as isize;
            for n in &ordered[1..] {
                let score = successors[n].len() as isize - predecessors[n].len() as isize;
                if score > best_score {
                    best = n.clone();
                    best_score = score;
                }
            }
            head.push(best.clone());
            best
        };
        successors.remove(&chosen);
        if let Some(preds) = predecessors.remove(&chosen) {
            for other in preds {
                if let Some(s) = successors.get_mut(&other) {
                    s.remove(&chosen);
                }
            }
        }
        for preds in predecessors.values_mut() {
            preds.remove(&chosen);
        }
    }
    tail.reverse();
    head.extend(tail);
    let position: FxHashMap<&str, usize> = head
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let mut edges = Vec::new();
    for (src, dsts) in graph {
        for dst in dsts {
            if position[src.as_str()] > position[dst.as_str()] {
                edges.push((src.clone(), dst.clone()));
            }
        }
    }
    edges.sort();
    edges
}

fn new_back_edges(manifest: &Manifest) -> BTreeSet<(String, String)> {
    let uses = manifest.graph();
    let carried: BTreeSet<(String, String)> = manifest.back_edges().into_iter().collect();
    let mut base: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (src, targets) in &uses {
        let kept: Vec<String> = targets
            .iter()
            .filter(|t| !carried.contains(&(src.clone(), (*t).clone())))
            .cloned()
            .collect();
        base.insert(src.clone(), kept);
    }
    let mut chosen = carried.clone();
    for edge in feedback_edges(&base) {
        chosen.insert(edge);
    }
    let chosen_vec: Vec<(String, String)> = chosen.iter().cloned().collect();
    let unneeded: BTreeSet<(String, String)> = unneeded_back_edges(&uses, &chosen_vec)
        .into_iter()
        .collect();
    chosen
        .difference(&unneeded)
        .filter(|e| !carried.contains(*e))
        .cloned()
        .collect()
}

fn cycle_facts(analysis: &Analysis, manifest: &Manifest) -> BTreeMap<String, usize> {
    let new_edges = new_back_edges(manifest);
    if new_edges.is_empty() {
        return BTreeMap::new();
    }
    let mut seen: BTreeMap<(String, usize, String), String> = BTreeMap::new();
    let where_lca = if manifest.directory.is_empty() {
        "."
    } else {
        manifest.directory.as_str()
    };
    for proj in &analysis.projections {
        if proj.exempt()
            || proj.lca != manifest.directory
            || !new_edges.contains(&(proj.cf.clone(), proj.ct.clone()))
        {
            continue;
        }
        let (path, line) = proj.site();
        let message = format!(
            "{} ({}) closes a cycle: {} -> {} is a back-edge of {where_lca}",
            proj.fact.edge(),
            proj.fact.detail,
            proj.cf,
            proj.ct
        );
        let dk = proj.debt_key(None);
        seen.insert((path, line, message), dk.key);
    }
    let mut counts = BTreeMap::new();
    for key in seen.values() {
        *counts.entry(key.clone()).or_insert(0) += 1;
    }
    counts
}

type RecordResult = (Vec<String>, Vec<String>, Vec<Diagnostic>);

fn record_debt(
    universe: &Universe,
    targets: &[String],
    analysis_opt: Option<&Analysis>,
    naming: &Naming<'_>,
) -> Result<RecordResult, String> {
    let owned_analysis;
    let current = match analysis_opt {
        Some(a) => a,
        None => {
            owned_analysis = engine::analyze(universe, None)?;
            &owned_analysis
        }
    };
    refuse_malformed(&current.diagnostics, "record")?;
    let mut tables: Baselines = current
        .manifests
        .iter()
        .map(|(owner, m)| (owner.clone(), m.debt.clone()))
        .collect();
    let recordable: Vec<Diagnostic> = current
        .diagnostics
        .iter()
        .filter(|d| d.debt.is_some() && within_any(&d.path, targets))
        .cloned()
        .collect();
    for ((dir, code, key), found) in tally(&recordable) {
        let rows = tables.entry(dir).or_default().entry(code).or_default();
        let updated = named_entry(raised_entry(rows.get(&key), found.len()), naming);
        rows.insert(key, updated);
    }
    for (dir, manifest) in &current.manifests {
        if !within_any(dir, targets) {
            continue;
        }
        let facts = cycle_facts(current, manifest);
        if facts.is_empty() {
            continue;
        }
        let edges = tables
            .entry(dir.clone())
            .or_default()
            .entry(Code::CycleEdge)
            .or_default();
        for (key, count) in facts {
            let updated = named_entry(raised_entry(edges.get(&key), count), naming);
            edges.insert(key, updated);
        }
    }
    let mut written = Vec::new();
    let mut created = Vec::new();
    for (dir, table) in &tables {
        if let Some(path) = write_baseline(universe, dir, table)? {
            if !current.manifests.contains_key(dir) {
                created.push(path.clone());
            }
            written.push(path);
        }
    }
    let unrecordable: Vec<Diagnostic> = current
        .diagnostics
        .iter()
        .filter(|d| {
            d.debt.is_none()
                && !matches!(d.code, Code::ManifestCycle | Code::DebtPaid)
                && within_any(&d.path, targets)
        })
        .cloned()
        .collect();
    Ok((written, created, unrecordable))
}

fn run_record(
    universe: &Universe,
    paths: &[String],
    owner: &str,
    until: &str,
    today: &str,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let naming = Naming {
        owner,
        until,
        today,
    };
    let (written, created, unrecordable) = record_debt(universe, paths, None, &naming)?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for path in &written {
        stdout.push(format!("meizel: wrote {path}"));
    }
    if let Some(notice) = created_notice(&created) {
        stdout.push(notice);
    }
    for d in &unrecordable {
        stdout.push(d.render());
    }
    if !unrecordable.is_empty() {
        let codes: BTreeSet<&str> = unrecordable.iter().map(|d| d.code.as_str()).collect();
        let joined: Vec<&str> = codes.into_iter().collect();
        stderr.push(format!(
            "meizel: {} violations cannot be recorded [{}]",
            unrecordable.len(),
            joined.join(", ")
        ));
        return Ok((1, stdout, stderr));
    }
    Ok((0, stdout, stderr))
}

fn prune_debt(universe: &Universe, analysis_opt: Option<&Analysis>) -> Result<Vec<String>, String> {
    let owned_analysis;
    let current = match analysis_opt {
        Some(a) => {
            refuse_malformed(&a.diagnostics, "prune")?;
            if !a.manifests.values().any(|m| !m.debt.is_empty()) {
                return Ok(Vec::new());
            }
            a
        }
        None => {
            let (policy, _) = load_policy(universe);
            let (manifests, manifest_diags) = load_manifests(universe, &policy.state_kinds);
            refuse_malformed(&manifest_diags, "prune")?;
            if !manifests.values().any(|m| !m.debt.is_empty()) {
                return Ok(Vec::new());
            }
            owned_analysis = engine::analyze(universe, None)?;
            refuse_malformed(&owned_analysis.diagnostics, "prune")?;
            &owned_analysis
        }
    };
    let found = tally(&current.diagnostics);
    let mut lines = Vec::new();
    for (owner, manifest) in &current.manifests {
        if manifest.debt.is_empty() {
            continue;
        }
        let unneeded: BTreeSet<(String, String)> =
            unneeded_back_edges(&manifest.graph(), &manifest.back_edges())
                .into_iter()
                .collect();
        let mut table = DebtTable::new();
        for (&code, rows) in &manifest.debt {
            let mut kept = BTreeMap::new();
            for (key, entry) in rows {
                if code == Code::CycleEdge && unneeded.contains(&local_edge(key)) {
                    continue;
                }
                let count = found
                    .get(&(owner.clone(), code, key.clone()))
                    .map_or(0, Vec::len);
                let lowered = lowered_entry(entry, count);
                if lowered.count > 0 {
                    kept.insert(key.clone(), lowered);
                }
            }
            if !kept.is_empty() {
                table.insert(code, kept);
            }
        }
        if write_baseline(universe, owner, &table)?.is_some() {
            lines.push(format!(
                "{}: {} recorded debts lowered to {}",
                manifest_path(owner),
                total(&manifest.debt),
                total(&table)
            ));
        }
    }
    Ok(lines)
}

// ---------------------------------------------------------------------------
// Resolve (`meizel debt resolve`)
// ---------------------------------------------------------------------------

type ConflictEntries = BTreeMap<(String, String), DebtEntry>;

struct ConflictHunk {
    line: usize,
    table: Option<String>,
    ours: Vec<String>,
    theirs: Vec<String>,
}

struct ConflictScan {
    plain: Vec<String>,
    outside: ConflictEntries,
    hunks: Vec<ConflictHunk>,
}

fn parse_inline_entry(raw: &str) -> Result<DebtEntry, String> {
    let doc: toml::Value =
        toml::from_str(&format!("v = {raw}")).map_err(|_| "it is not TOML".to_string())?;
    let val = doc
        .as_table()
        .and_then(|t| t.get("v"))
        .ok_or_else(|| "it is not TOML".to_string())?;
    let mut problems = Vec::new();
    let entry = read_entry(val, "", &mut |msg| {
        problems.push(msg.strip_prefix(": ").unwrap_or(&msg).to_string());
    });
    entry.ok_or_else(|| problems.join("; "))
}

fn after_marker(line: &str, mode: &str) -> Option<&'static str> {
    let mark = line.get(..7)?;
    match mark {
        "<<<<<<<" => Some("ours"),
        "|||||||" if !mode.is_empty() => Some("base"),
        "=======" if !mode.is_empty() => Some("theirs"),
        ">>>>>>>" if !mode.is_empty() => Some(""),
        _ => None,
    }
}

fn merged_side(mine: &DebtEntry, other: &DebtEntry) -> Option<DebtEntry> {
    if !mine.owner.is_empty() && !other.owner.is_empty() && mine.owner != other.owner {
        return None;
    }
    if !mine.until.is_empty() && !other.until.is_empty() && mine.until != other.until {
        return None;
    }
    Some(DebtEntry {
        count: mine.count.min(other.count),
        owner: if mine.owner.is_empty() {
            other.owner.clone()
        } else {
            mine.owner.clone()
        },
        until: if mine.until.is_empty() {
            other.until.clone()
        } else {
            mine.until.clone()
        },
    })
}

fn resolve_debt_conflicts(text: &str, where_: &str) -> (String, Vec<String>) {
    let debt_table_re = Regex::new(r"^\[\s*debt\.([^\]\s]+)\s*\]\s*(?:#.*)?$").unwrap();
    let any_table_re = Regex::new(r"^\s*\[").unwrap();
    let entry_re = Regex::new(r#"^("(?:[^"\\]|\\.)*")\s*=\s*(\d+|\{.*\})\s*(?:#.*)?$"#).unwrap();

    let mut scan = ConflictScan {
        plain: Vec::new(),
        outside: BTreeMap::new(),
        hunks: Vec::new(),
    };
    let mut table: Option<String> = None;
    let mut mode = "";
    let mut start = 0usize;
    let mut ours: Vec<String> = Vec::new();
    let mut theirs: Vec<String> = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let number = idx + 1;
        if let Some(after) = after_marker(line, mode) {
            if after == "ours" {
                start = number;
                ours.clear();
                theirs.clear();
            } else if after.is_empty() {
                let hunk_table = table.clone();
                let last_named = ours
                    .iter()
                    .filter_map(|l| debt_table_re.captures(l).map(|c| c[1].to_string()))
                    .next_back();
                if let Some(named) = last_named {
                    table = Some(named);
                }
                scan.hunks.push(ConflictHunk {
                    line: start,
                    table: hunk_table,
                    ours: std::mem::take(&mut ours),
                    theirs: std::mem::take(&mut theirs),
                });
            }
            mode = after;
            continue;
        }
        if mode.is_empty() {
            if let Some(cap) = debt_table_re.captures(line) {
                table = Some(cap[1].to_string());
            } else if any_table_re.is_match(line) {
                scan.plain.push(line.to_string());
                table = None;
            } else if let Some(ref tbl_name) = table {
                if let Some(cap) = entry_re.captures(line.trim()) {
                    if let (Ok(key), Ok(val)) = (
                        serde_json::from_str::<String>(&cap[1]),
                        parse_inline_entry(&cap[2]),
                    ) {
                        scan.outside.insert((tbl_name.clone(), key), val);
                    } else {
                        scan.plain.push(line.to_string());
                    }
                }
            } else {
                scan.plain.push(line.to_string());
            }
        } else if mode == "ours" {
            ours.push(line.to_string());
        } else if mode == "theirs" {
            theirs.push(line.to_string());
        }
    }

    if scan.hunks.is_empty() {
        return (text.to_string(), Vec::new());
    }

    let parse_side = |side: &[String],
                      initial: Option<&String>|
     -> Result<ConflictEntries, String> {
        let mut cur_table = initial.cloned();
        let mut found: ConflictEntries = BTreeMap::new();
        for text in side {
            let line = text.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(cap) = debt_table_re.captures(line) {
                cur_table = Some(cap[1].to_string());
                continue;
            }
            let (Some(cap), Some(tbl_name)) = (entry_re.captures(line), cur_table.as_ref()) else {
                return Err(format!("`{line}` is not a debt entry"));
            };
            let key = serde_json::from_str::<String>(&cap[1])
                .map_err(|_| format!("`{line}` is not a debt entry"))?;
            let value = parse_inline_entry(&cap[2])
                .map_err(|problem| format!("`{line}` is not a debt entry ({problem})"))?;
            let full_key = (tbl_name.clone(), key);
            let merged = match found.get(&full_key) {
                None => value,
                Some(prev) => merged_side(prev, &value).ok_or_else(|| {
                    format!("`{line}` names a different owner or condition than the line before it")
                })?,
            };
            found.insert(full_key, merged);
        }
        Ok(found)
    };

    let mut merged = scan.outside;
    let mut problems = Vec::new();
    for hunk in &scan.hunks {
        let ours_res = parse_side(&hunk.ours, hunk.table.as_ref());
        let theirs_res = parse_side(&hunk.theirs, hunk.table.as_ref());
        let (ours_map, theirs_map) = match (ours_res, theirs_res) {
            (Ok(o), Ok(t)) => (o, t),
            (Err(p), _) | (_, Err(p)) => {
                problems.push(format!("{where_}:{}: {p}; decide it by hand", hunk.line));
                continue;
            }
        };
        let keys: BTreeSet<&(String, String)> = ours_map.keys().chain(theirs_map.keys()).collect();
        let mut hunk_out: ConflictEntries = BTreeMap::new();
        let mut conflict_msg = None;
        for key in keys {
            match (ours_map.get(key), theirs_map.get(key)) {
                (Some(m), None) | (None, Some(m)) => {
                    hunk_out.insert(key.clone(), m.clone());
                }
                (Some(m), Some(o)) => match merged_side(m, o) {
                    Some(joined) => {
                        hunk_out.insert(key.clone(), joined);
                    }
                    None => {
                        conflict_msg = Some(format!(
                            "both sides of `{}` name a different owner or condition",
                            key.1
                        ));
                        break;
                    }
                },
                (None, None) => {}
            }
        }
        if let Some(msg) = conflict_msg {
            problems.push(format!("{where_}:{}: {msg}; decide it by hand", hunk.line));
        } else {
            merged.extend(hunk_out);
        }
    }
    if !problems.is_empty() {
        return (text.to_string(), problems);
    }

    let mut raw_table = toml::map::Map::new();
    for ((code, key), entry) in merged {
        let rows = raw_table
            .entry(code)
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        if let Some(map) = rows.as_table_mut() {
            map.insert(key, entry_to_toml(&entry));
        }
    }
    let mut reported = Vec::new();
    let parsed = parse_debt(&toml::Value::Table(raw_table), &mut |msg| {
        reported.push(format!("{where_}: {msg}"));
    });
    if !reported.is_empty() {
        return (text.to_string(), reported);
    }
    let plain_text = format!("{}\n", scan.plain.join("\n"));
    (set_debt(&plain_text, &parsed), Vec::new())
}

fn resolve_conflicts_cmd(universe: &Universe, paths: &[String]) -> Result<Vec<String>, String> {
    let mut writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut problems = Vec::new();
    for rel in paths {
        if rel.rsplit('/').next() != Some(MANIFEST) {
            problems.push(format!("{rel}: not a meizel.toml"));
            continue;
        }
        let owner = rel
            .strip_suffix(MANIFEST)
            .unwrap_or(rel)
            .trim_end_matches('/');
        let text = manifest_text_or_empty(&universe.root, owner);
        let (resolved, found) = resolve_debt_conflicts(&text, rel);
        problems.extend(found);
        if resolved != text {
            writes.insert(universe.root.join(rel), resolved);
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    universe
        .apply_writes(&writes, &[])
        .map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = writes
        .keys()
        .filter_map(|p| p.strip_prefix(&universe.root).ok())
        .map(|p| {
            format!(
                "meizel: resolved {}",
                p.to_string_lossy().replace('\\', "/")
            )
        })
        .collect();
    lines.sort();
    let fresh = Universe::from_repo(&universe.root).map_err(|e| e.to_string())?;
    lines.extend(prune_debt(&fresh, None)?);
    Ok(lines)
}

// ---------------------------------------------------------------------------
// Sites, Approved, Propagation
// ---------------------------------------------------------------------------

fn target_under(target: &str, prefix: &str) -> bool {
    target == prefix
        || target.starts_with(&format!("{prefix}."))
        || target.starts_with(&format!("{prefix}/"))
}

fn parse_patch_code(name: &str) -> Result<Code, String> {
    for &c in PATCH_CODES {
        if c.as_str() == name {
            return Ok(c);
        }
    }
    let codes: Vec<&str> = PATCH_CODES.iter().map(|c| c.as_str()).collect();
    Err(format!(
        "{}: no sites are listed for this code; the codes are {}",
        py_repr(name),
        codes.join(", ")
    ))
}

fn scan_selected_files(
    universe: &Universe,
    policy: &Policy,
    paths: &[String],
) -> Result<BTreeMap<String, FileScan>, String> {
    let enabled = policy.enabled_languages()?;
    let mut out = BTreeMap::new();
    let path_set: FxHashSet<&str> = paths.iter().map(String::as_str).collect();
    if enabled.iter().any(|e| e == "python") {
        let mods = PythonModules::build(universe)?;
        let sources = Sources::default();
        let shared = ScannerShared::from_policy(policy);
        for p in &mods.python_files {
            if !path_set.contains(p.as_str()) {
                continue;
            }
            let text = universe
                .load_text(p)
                .map_err(|e| format!("{p}: cannot read: {e}"))?;
            let scan = scan_python_source(&mods, p, &text, &sources, &shared)?;
            out.insert(p.clone(), scan);
        }
    }
    if enabled.iter().any(|e| e == "typescript") {
        let ts_cfg = load_ts_config(policy)?;
        let ts_all: Vec<String> = typescript_files(universe, &ts_cfg)
            .into_iter()
            .filter(|p| path_set.contains(p.as_str()))
            .collect();
        if !ts_all.is_empty() {
            for (p, s) in scan_typescript_files(universe, &ts_all, &ts_cfg)? {
                out.insert(p, s);
            }
        }
    }
    Ok(out)
}

#[derive(Serialize)]
struct SiteRow {
    path: String,
    line: usize,
    code: String,
    form: String,
    target: String,
}

fn list_sites(
    universe: &Universe,
    code: &str,
    prefixes: &[String],
    paths: &[String],
) -> Result<Vec<SiteRow>, String> {
    let wanted = parse_patch_code(code)?;
    let (policy, problems) = load_policy(universe);
    if let Some(first) = problems.first() {
        return Err(first.render());
    }
    let scopes: Vec<String> = paths
        .iter()
        .map(|p| p.trim_end_matches('/').to_string())
        .collect();
    let enabled = policy.enabled_languages()?;
    let mut candidates = Vec::new();
    if enabled.iter().any(|e| e == "python") {
        for p in universe.files_ending(&[".py"]) {
            if scopes.is_empty() || scopes.iter().any(|s| within(&p, s)) {
                candidates.push(p);
            }
        }
    }
    if enabled.iter().any(|e| e == "typescript") {
        let ts_cfg = load_ts_config(&policy)?;
        for p in typescript_files(universe, &ts_cfg) {
            if scopes.is_empty() || scopes.iter().any(|s| within(&p, s)) {
                candidates.push(p);
            }
        }
    }
    let scans = scan_selected_files(universe, &policy, &candidates)?;
    let mut found = Vec::new();
    for (path, scan) in scans {
        for patch in scan.patches {
            if patch.code == wanted
                && (prefixes.is_empty() || prefixes.iter().any(|p| target_under(&patch.target, p)))
            {
                found.push(SiteRow {
                    path: path.clone(),
                    line: patch.line,
                    code: wanted.as_str().to_string(),
                    form: patch.form,
                    target: patch.target,
                });
            }
        }
    }
    found.sort_by(|a, b| {
        a.target
            .cmp(&b.target)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.form.cmp(&b.form))
    });
    Ok(found)
}

fn format_sites(found: &[SiteRow], as_json: bool) -> Result<String, String> {
    if as_json {
        return serde_json::to_string_pretty(found).map_err(|e| e.to_string());
    }
    let mut lines: Vec<String> = found
        .iter()
        .map(|s| format!("{}:{}: {} {}", s.path, s.line, s.form, s.target))
        .collect();
    let files: BTreeSet<&str> = found.iter().map(|s| s.path.as_str()).collect();
    lines.push(format!(
        "meizel: {} in {}",
        counted(found.len(), "site", "sites"),
        counted(files.len(), "file", "files")
    ));
    Ok(lines.join("\n"))
}

#[derive(Serialize)]
struct ApprovalRow {
    path: String,
    sites: usize,
    why: String,
}

fn list_approved(universe: &Universe) -> Result<Vec<ApprovalRow>, String> {
    let (policy, problems) = load_policy(universe);
    if let Some(first) = problems.first() {
        return Err(first.render());
    }
    let listed = policy.reasons("approved-patches", "files");
    let present: Vec<String> = listed
        .keys()
        .filter(|p| universe.files.contains(p.as_str()))
        .cloned()
        .collect();
    let scans = scan_selected_files(universe, &policy, &present)?;
    Ok(listed
        .into_iter()
        .map(|(path, why)| ApprovalRow {
            sites: scans.get(&path).map_or(0, |s| s.patches.len()),
            path,
            why,
        })
        .collect())
}

fn format_approved(found: &[ApprovalRow], as_json: bool) -> Result<String, String> {
    if as_json {
        return serde_json::to_string_pretty(found).map_err(|e| e.to_string());
    }
    let mut lines: Vec<String> = found
        .iter()
        .map(|item| {
            format!(
                "{}: {} -- {}",
                item.path,
                counted(item.sites, "site", "sites"),
                item.why
            )
        })
        .collect();
    let total_sites: usize = found.iter().map(|i| i.sites).sum();
    lines.push(format!(
        "meizel: {} in {}, not recorded as debt",
        counted(total_sites, "patch site", "patch sites"),
        counted(found.len(), "approved file", "approved files")
    ));
    Ok(lines.join("\n"))
}

struct WorldReadSite {
    path: String,
    line: usize,
    wrapper: String,
}

struct WorldReadWrapper {
    name: String,
    path: String,
    line: usize,
    sites: usize,
    acquires: bool,
}

struct WorldReadCollector<'a> {
    arena: &'a ScopeArena,
    root_scope: usize,
    module: &'a str,
    defined_top: &'a FxHashSet<String>,
    path: &'a str,
    line_index: &'a LineIndex,
    prefix: String,
    current: String,
    spans: Vec<(usize, usize, String)>,
    defined: Vec<(String, usize)>,
    calls: Vec<(String, String, String, usize)>,
}

impl<'a> WorldReadCollector<'a> {
    fn callee_name(&self, func: &ast::Expr) -> Option<String> {
        let (base, attrs) = dotted_chain(func)?;
        let (origin, _) = self.arena.find(self.root_scope, base);
        if let Some(o) = origin {
            let mut parts = vec![o];
            parts.extend(attrs.into_iter().map(str::to_string));
            return Some(parts.join("."));
        }
        if attrs.is_empty() && self.defined_top.contains(base) {
            return Some(format!("{}.{base}", self.module));
        }
        None
    }
}

impl<'a> Visitor<'a> for WorldReadCollector<'a> {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::FunctionDef(f) => {
                let name = format!("{}{}", self.prefix, f.name.as_str());
                let start = self.line_index.line_index(f.range.start()).get();
                let end = self.line_index.line_index(f.range.end()).get();
                self.spans.push((start, end, name.clone()));
                self.defined.push((name.clone(), start));
                let saved_prefix = std::mem::replace(&mut self.prefix, format!("{name}."));
                let saved_current = std::mem::replace(&mut self.current, name);
                for s in &f.body {
                    self.visit_stmt(s);
                }
                self.prefix = saved_prefix;
                self.current = saved_current;
            }
            ast::Stmt::ClassDef(c) => {
                let next_prefix = format!("{}{}.", self.prefix, c.name.as_str());
                let saved_prefix = std::mem::replace(&mut self.prefix, next_prefix);
                for s in &c.body {
                    self.visit_stmt(s);
                }
                self.prefix = saved_prefix;
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(call) = expr
            && let Some(callee) = self.callee_name(&call.func)
        {
            let caller = if self.current.is_empty() {
                self.module.to_string()
            } else {
                format!("{}.{}", self.module, self.current)
            };
            let line = self.line_index.line_index(call.range().start()).get();
            self.calls
                .push((caller, callee, self.path.to_string(), line));
        }
        walk_expr(self, expr);
    }
}

fn dotted_py_module(path: &str) -> String {
    let stem = path.strip_suffix(".py").unwrap_or(path);
    let parts: Vec<&str> = stem.split('/').collect();
    if parts.last() == Some(&"__init__") {
        parts[..parts.len().saturating_sub(1)].join(".")
    } else {
        parts.join(".")
    }
}

fn run_propagation(universe: &Universe, analysis: &Analysis, top: usize) -> String {
    let mut roots = FxHashSet::default();
    for (owner, m) in &analysis.manifests {
        for name in m.roots.keys() {
            roots.insert(join_owner(owner, name));
        }
    }
    let measured: Vec<&str> = analysis
        .scans
        .keys()
        .filter(|p| {
            p.ends_with(".py")
                && !roots.contains(p.as_str())
                && !is_test_path(p)
                && in_ambient_scope(p, &analysis.manifests)
        })
        .map(String::as_str)
        .collect();

    let empty_aliases: FxHashMap<&str, &str> = FxHashMap::default();
    let mut acquiring: FxHashSet<String> = FxHashSet::default();
    let mut defined: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut calls: Vec<(String, String, String, usize)> = Vec::new();

    for path in measured {
        let Ok(text) = universe.load_text(path) else {
            continue;
        };
        let Ok(parsed) = parse_module(&text) else {
            continue;
        };
        let module = dotted_py_module(path);
        let mut arena = ScopeArena::new(&empty_aliases);
        let root_scope = arena.push(None, false);
        let pkg: Vec<&str> = match path.rsplit_once('/') {
            Some((dir, _)) => dir.split('/').collect(),
            None => Vec::new(),
        };
        arena.collect_scope(root_scope, parsed.suite(), &pkg, true);
        let defined_top: FxHashSet<String> = parsed
            .suite()
            .iter()
            .filter_map(|s| match s {
                ast::Stmt::FunctionDef(f) => Some(f.name.to_string()),
                ast::Stmt::ClassDef(c) => Some(c.name.to_string()),
                _ => None,
            })
            .collect();
        let line_index = LineIndex::from_source_text(&text);
        let mut collector = WorldReadCollector {
            arena: &arena,
            root_scope,
            module: &module,
            defined_top: &defined_top,
            path,
            line_index: &line_index,
            prefix: String::new(),
            current: String::new(),
            spans: Vec::new(),
            defined: Vec::new(),
            calls: Vec::new(),
        };
        for stmt in parsed.suite() {
            collector.visit_stmt(stmt);
        }
        for acq in &analysis.scans[path].ambient {
            let best = collector
                .spans
                .iter()
                .filter(|(s, e, _)| *s <= acq.line && acq.line <= *e)
                .min_by_key(|(s, e, _)| e - s);
            if let Some((_, _, holder)) = best {
                acquiring.insert(format!("{module}.{holder}"));
            }
        }
        for (name, line) in collector.defined {
            defined.insert(format!("{module}.{name}"), (path.to_string(), line));
        }
        calls.extend(collector.calls);
    }

    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (caller, callee, _, _) in &calls {
        edges
            .entry(caller.clone())
            .or_default()
            .insert(callee.clone());
    }
    let mut inside = acquiring.clone();
    let mut changed = true;
    while changed {
        changed = false;
        for (caller, callees) in &edges {
            if !inside.contains(caller) && callees.iter().any(|c| inside.contains(c)) {
                inside.insert(caller.clone());
                changed = true;
            }
        }
    }

    let mut sites: Vec<WorldReadSite> = calls
        .into_iter()
        .filter(|(caller, callee, _, _)| inside.contains(callee) && !acquiring.contains(caller))
        .map(|(_, callee, path, line)| WorldReadSite {
            path,
            line,
            wrapper: callee,
        })
        .collect();
    sites.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line)));

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &sites {
        *counts.entry(s.wrapper.as_str()).or_insert(0) += 1;
    }
    let mut wrappers: Vec<WorldReadWrapper> = inside
        .iter()
        .filter_map(|name| {
            let &(ref path, line) = defined.get(name)?;
            let count = counts.get(name.as_str()).copied().unwrap_or(0);
            if count == 0 {
                return None;
            }
            Some(WorldReadWrapper {
                name: name.clone(),
                path: path.clone(),
                line,
                sites: count,
                acquires: acquiring.contains(name),
            })
        })
        .collect();
    wrappers.sort_by(|a, b| b.sites.cmp(&a.sites).then_with(|| a.name.cmp(&b.name)));

    let inherited = wrappers.iter().filter(|w| !w.acquires).count();
    let mut lines = vec![format!(
        "meizel: world reads that travel through a function: {} sites (upper bound: a call that passes the value counts too; not in the ledger) reaching {} functions, {inherited} of them only by calling another",
        sites.len(),
        wrappers.len()
    )];
    if sites.is_empty() {
        lines.push(
            "meizel: no production call reaches a function that acquires the world".to_string(),
        );
        return lines.join("\n");
    }
    let shown = top.min(wrappers.len());
    lines.push(format!("meizel: the {shown} widest:"));
    for w in wrappers.iter().take(top) {
        let suffix = if w.acquires { "" } else { "  (through a call)" };
        lines.push(format!(
            "meizel: {:5}  {}:{}  {}{suffix}",
            w.sites, w.path, w.line, w.name
        ));
    }
    lines.push("meizel: the sites:".to_string());
    for s in &sites {
        lines.push(format!("meizel: {}:{}  -> {}", s.path, s.line, s.wrapper));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Symbol moves (`debt_symbol.py`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct SymbolMove {
    old: String,
    name: String,
    new: String,
}

fn parse_symbol_moves(specs: &[String]) -> Result<Vec<SymbolMove>, String> {
    let mut moves = Vec::new();
    for spec in specs {
        let (head, new) = spec.split_once('=').unwrap_or((spec, ""));
        let (old, name) = head.split_once("::").unwrap_or((head, ""));
        let valid = SYMBOL_EXTENSIONS.iter().any(|ext| old.ends_with(ext))
            && SYMBOL_EXTENSIONS.iter().any(|ext| new.ends_with(ext))
            && is_py_identifier(name)
            && old != new;
        if !valid {
            return Err(format!(
                "{}: a symbol move is written OLD_FILE::NAME=NEW_FILE with two different Python or TypeScript files and the name of a top-level function or class",
                py_repr(spec)
            ));
        }
        moves.push(SymbolMove {
            old: old.to_string(),
            name: name.to_string(),
            new: new.to_string(),
        });
    }
    Ok(moves)
}

fn parse_symbol_move_lines(text: &str) -> Vec<SymbolMove> {
    let re = Regex::new(
        r"(?m)^Symbol-Move:[ \t]*([^\s:]+\.py)::(\w+)[ \t]*->[ \t]*([^\s]+\.py)(?:[ \t]*(?:—|--)\s*.*)?$",
    )
    .unwrap();
    let mut moves = Vec::new();
    for cap in re.captures_iter(text) {
        let mv = SymbolMove {
            old: cap[1].to_string(),
            name: cap[2].to_string(),
            new: cap[3].to_string(),
        };
        if mv.old != mv.new && !moves.contains(&mv) {
            moves.push(mv);
        }
    }
    moves
}

fn py_symbol_span(path: &str, source: &str, name: &str) -> Result<Option<(usize, usize)>, String> {
    let parsed = parse_module(source).map_err(|e| format!("{path}: cannot parse: {}", e.error))?;
    let li = LineIndex::from_source_text(source);
    for stmt in parsed.suite() {
        let (sym_name, decos, range) = match stmt {
            ast::Stmt::FunctionDef(f) => (f.name.as_str(), &f.decorator_list, f.range),
            ast::Stmt::ClassDef(c) => (c.name.as_str(), &c.decorator_list, c.range),
            _ => continue,
        };
        if sym_name == name {
            let mut first = li.line_index(range.start()).get();
            for d in decos {
                first = first.min(li.line_index(d.range.start()).get());
            }
            let last = li.line_index(range.end()).get();
            return Ok(Some((first, last)));
        }
    }
    Ok(None)
}

struct TsLineTable {
    starts: Vec<usize>,
}

impl TsLineTable {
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
}

fn strip_ts_transparent<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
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

fn is_ts_fn_expr(expr: &Expression<'_>) -> bool {
    matches!(
        expr,
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
    )
}

fn ts_symbol_span(path: &str, source: &str, name: &str) -> Option<(usize, usize)> {
    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or_default();
    let ret = Parser::new(&alloc, source, st).parse();
    let lines = TsLineTable::new(source);
    for stmt in &ret.program.body {
        match stmt {
            Statement::FunctionDeclaration(f)
                if f.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
            {
                return Some((lines.line_of(f.span.start), lines.line_of(f.span.end)));
            }
            Statement::ClassDeclaration(c)
                if c.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
            {
                return Some((lines.line_of(c.span.start), lines.line_of(c.span.end)));
            }
            Statement::VariableDeclaration(v) => {
                for d in &v.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && id.name.as_str() == name
                        && d.init
                            .as_ref()
                            .is_some_and(|init| is_ts_fn_expr(strip_ts_transparent(init)))
                    {
                        return Some((lines.line_of(v.span.start), lines.line_of(v.span.end)));
                    }
                }
            }
            Statement::ExportNamedDeclaration(exp) => match &exp.declaration {
                Some(Declaration::FunctionDeclaration(f))
                    if f.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
                {
                    return Some((lines.line_of(exp.span.start), lines.line_of(exp.span.end)));
                }
                Some(Declaration::ClassDeclaration(c))
                    if c.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
                {
                    return Some((lines.line_of(exp.span.start), lines.line_of(exp.span.end)));
                }
                Some(Declaration::VariableDeclaration(v)) => {
                    for d in &v.declarations {
                        if let BindingPattern::BindingIdentifier(id) = &d.id
                            && id.name.as_str() == name
                            && d.init
                                .as_ref()
                                .is_some_and(|init| is_ts_fn_expr(strip_ts_transparent(init)))
                        {
                            return Some((
                                lines.line_of(exp.span.start),
                                lines.line_of(exp.span.end),
                            ));
                        }
                    }
                }
                _ => {}
            },
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f)
                    if f.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
                {
                    return Some((lines.line_of(exp.span.start), lines.line_of(exp.span.end)));
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c)
                    if c.id.as_ref().is_some_and(|i| i.name.as_str() == name) =>
                {
                    return Some((lines.line_of(exp.span.start), lines.line_of(exp.span.end)));
                }
                _ => {}
            },
            _ => {}
        }
    }
    None
}

fn source_symbol_span(
    path: &str,
    source: &[u8],
    name: &str,
) -> Result<Option<(usize, usize)>, String> {
    let text = String::from_utf8(source.to_vec())
        .map_err(|e| format!("{path}: cannot decode UTF-8: {e}"))?;
    if path.ends_with(".py") {
        py_symbol_span(path, &text, name)
    } else {
        Ok(ts_symbol_span(path, &text, name))
    }
}

fn defines_symbol(path: &str, source: &[u8], name: &str) -> Result<bool, String> {
    Ok(source_symbol_span(path, source, name)?.is_some())
}

fn diagnose_single_scan(
    universe: &Universe,
    scan: &FileScan,
    manifests: &BTreeMap<String, Manifest>,
    policy: &Policy,
) -> Result<Vec<Diagnostic>, String> {
    let (_, mut found, _) = judge_facts(&scan.facts, manifests);
    let (loaders, externals, owners) = declared_sites(manifests);
    let slice = [scan];
    found.extend(source_diagnostics(&slice, &loaders, &externals, &owners));
    let approved = policy.reasons("approved-patches", "files");
    found.extend(patch_diagnostics(&slice, &approved, &scan.facts));
    found.extend(ambient_diagnostics(&slice, manifests));
    found.extend(type_cast_diagnostics(&slice));
    found.extend(any_collaborator_diagnostics(&slice));
    found.extend(purity_diagnostics(&slice, &slice, manifests, policy));
    if scan.language == Language::Python {
        let mods = PythonModules::build(universe)?;
        let mut scans = BTreeMap::new();
        scans.insert(scan.path.clone(), scan.clone());
        found.extend(python_rules(&mods, &scans, &slice, manifests, policy));
    }
    let mut seen = BTreeSet::new();
    let mut distinct = Vec::new();
    for d in found {
        let key = (
            d.path.clone(),
            d.line,
            d.code.as_str().to_string(),
            d.message.clone(),
        );
        if seen.insert(key) {
            distinct.push(d);
        }
    }
    Ok(distinct)
}

fn symbol_debt(
    universe: &Universe,
    base: &str,
    manifests: &BTreeMap<String, Manifest>,
    path: &str,
    source: &[u8],
    name: &str,
    is_base: bool,
) -> Result<BTreeMap<(Code, String, String), usize>, String> {
    let (policy, _) = load_policy(universe);
    let text = String::from_utf8(source.to_vec())
        .map_err(|e| format!("{path}: cannot decode UTF-8: {e}"))?;
    let span = source_symbol_span(path, source, name)?
        .ok_or_else(|| format!("{path} defines no top-level function or class {name}"))?;
    let scan = if path.ends_with(".py") {
        let mods = PythonModules::build(universe)?;
        let mut py_texts: FxHashMap<String, String> = mods
            .python_files
            .iter()
            .filter_map(|p| universe.load_text(p).ok().map(|t| (p.clone(), t)))
            .collect();
        py_texts.insert(path.to_string(), text.clone());
        let sources = python_sources(manifests, &policy, &mods, &py_texts)?;
        let shared = ScannerShared::from_policy(&policy);
        scan_python_source(&mods, path, &text, &sources, &shared)?
    } else {
        let ts_cfg = load_ts_config(&policy)?;
        if is_base {
            let wt = universe
                .checkout_worktree(base)
                .map_err(|e| e.to_string())?;
            let scans = scan_typescript_files(&wt.universe, &[path.to_string()], &ts_cfg)?;
            scans
                .into_values()
                .next()
                .ok_or_else(|| format!("{path}: could not scan"))?
        } else {
            let scans = scan_typescript_files(universe, &[path.to_string()], &ts_cfg)?;
            scans
                .into_values()
                .next()
                .ok_or_else(|| format!("{path}: could not scan"))?
        }
    };
    let diags = diagnose_single_scan(universe, &scan, manifests, &policy)?;
    let mut found = BTreeMap::new();
    for item in diags {
        if let Some(dk) = item.debt
            && span.0 <= item.line
            && item.line <= span.1
        {
            *found.entry((item.code, dk.owner, dk.key)).or_insert(0) += 1;
        }
    }
    Ok(found)
}

// ---------------------------------------------------------------------------
// Carry (`meizel debt carry`)
// ---------------------------------------------------------------------------

fn parse_renames(specs: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut renames = Vec::new();
    for spec in specs {
        let (old, new) = spec.split_once('=').unwrap_or((spec, ""));
        if old.is_empty() || new.is_empty() || old == new {
            return Err(format!(
                "{}: a target rename is written OLD=NEW with two different names",
                py_repr(spec)
            ));
        }
        renames.push((old.to_string(), new.to_string()));
    }
    Ok(renames)
}

fn retargeted(key: &str, renames: &[(String, String)]) -> Option<String> {
    let (file, what) = key.split_once('#').unwrap_or((key, ""));
    let (form, target) = what.split_once(' ').unwrap_or((what, ""));
    for (old, new) in renames {
        if target == old || target.starts_with(&format!("{old}.")) {
            return Some(format!("{file}#{form} {new}{}", &target[old.len()..]));
        }
    }
    None
}

fn edge_owner(src: &str, dst: &str) -> String {
    match project_pair(src, dst) {
        Some((lca, _, _, _)) => lca,
        None => parent_of(src).to_string(),
    }
}

fn relocated(
    owner: &str,
    code: Code,
    key: &str,
    moved: &BTreeMap<String, String>,
    gone: &BTreeSet<String>,
) -> Option<(String, String)> {
    if code.is_edge() {
        let (head, name) = match key.split_once('#') {
            Some((h, n)) => (h, Some(n)),
            None => (key, None),
        };
        let (src, dst) = head.split_once(SEPARATOR).unwrap_or((head, ""));
        let old_src = join_owner(owner, src);
        let old_dst = join_owner(owner, dst);
        if !gone.contains(&old_src) && !gone.contains(&old_dst) {
            return None;
        }
        let new_src = moved.get(&old_src).unwrap_or(&old_src);
        let new_dst = moved.get(&old_dst).unwrap_or(&old_dst);
        let new_owner = edge_owner(new_src, new_dst);
        let within = if new_owner.is_empty() {
            0
        } else {
            new_owner.len() + 1
        };
        let edge = format!("{}{SEPARATOR}{}", &new_src[within..], &new_dst[within..]);
        let full = match name {
            Some(n) => format!("{edge}#{n}"),
            None => edge,
        };
        return Some((new_owner, full));
    }
    let (file, what) = key.split_once('#').unwrap_or((key, ""));
    let old = join_owner(owner, file);
    if !gone.contains(&old) {
        return None;
    }
    let new = moved.get(&old)?;
    let new_owner = parent_of(new).to_string();
    let new_key = file_key(&new_owner, new, what);
    Some((new_owner, new_key))
}

fn merged_entry(here: Option<&DebtEntry>, moved: &DebtEntry) -> DebtEntry {
    match here {
        None => moved.clone(),
        Some(h) => DebtEntry {
            count: h.count + moved.count,
            owner: if h.owner.is_empty() {
                moved.owner.clone()
            } else {
                h.owner.clone()
            },
            until: if h.until.is_empty() {
                moved.until.clone()
            } else {
                h.until.clone()
            },
        },
    }
}

fn run_carry(
    universe: &Universe,
    base_opt: Option<&str>,
    rename_target: &[String],
    move_symbol: &[String],
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let base = match base_opt {
        Some(b) => b.to_string(),
        None => default_base(universe),
    };
    let moved = renames_since(universe, &base)?;
    let baselines = read_baselines(universe)?;
    let renames = parse_renames(rename_target)?;
    let symbols = parse_symbol_moves(move_symbol)?;

    let gone: BTreeSet<String> = moved
        .keys()
        .filter(|old| !universe.files.contains(old.as_str()))
        .cloned()
        .collect();
    let mut tables = baselines.clone();
    let mut lines = Vec::new();
    for (owner, table) in &baselines {
        for (&code, rows) in table {
            for (key, entry) in rows {
                let target = relocated(owner, code, key, &moved, &gone).or_else(|| {
                    if PATCH_CODES.contains(&code) {
                        retargeted(key, &renames).map(|r| (owner.clone(), r))
                    } else {
                        None
                    }
                });
                let Some((t_owner, t_key)) = target else {
                    continue;
                };
                if t_owner == *owner && t_key == *key {
                    continue;
                }
                if let Some(src_rows) = tables.get_mut(owner).and_then(|t| t.get_mut(&code)) {
                    src_rows.remove(key);
                }
                let landing = tables
                    .entry(t_owner.clone())
                    .or_default()
                    .entry(code)
                    .or_default();
                let here = landing.get(&t_key);
                lines.push(format!(
                    "{} {} => {} ({})",
                    code.as_str(),
                    join_owner(owner, key),
                    join_owner(&t_owner, &t_key),
                    entry.count
                ));
                if let Some(h) = here
                    && !h.owner.is_empty()
                    && !entry.owner.is_empty()
                    && h.owner != entry.owner
                {
                    lines.push(format!(
                        "{} {}: kept owner {} over {}",
                        code.as_str(),
                        join_owner(&t_owner, &t_key),
                        h.owner,
                        entry.owner
                    ));
                }
                let combined = merged_entry(here, entry);
                landing.insert(t_key, combined);
            }
        }
    }

    if !symbols.is_empty() {
        let (policy, _) = load_policy(universe);
        let (manifests, _) = load_manifests(universe, &policy.state_kinds);
        for mv in &symbols {
            if !universe.files.contains(mv.new.as_str()) {
                return Err(format!(
                    "{} is not a file of the repository (missing, or ignored by git)",
                    mv.new
                ));
            }
            let before_bytes = git_show_bytes(universe, &base, &mv.old)?;
            let after_bytes = load_bytes(&universe.root, &mv.new)?;
            if has_file(&universe.root, &mv.old) {
                let cur_old = load_bytes(&universe.root, &mv.old)?;
                if defines_symbol(&mv.old, &cur_old, &mv.name)? {
                    return Err(format!(
                        "{} still defines {}: that is a copy, not a move",
                        mv.old, mv.name
                    ));
                }
            }
            if !defines_symbol(&mv.old, &before_bytes, &mv.name)? {
                return Err(format!(
                    "{} at {base} defines no top-level function or class {}",
                    mv.old, mv.name
                ));
            }
            if !defines_symbol(&mv.new, &after_bytes, &mv.name)? {
                return Err(format!(
                    "{} defines no top-level function or class {}",
                    mv.new, mv.name
                ));
            }
            let before_debt = symbol_debt(
                universe,
                &base,
                &manifests,
                &mv.old,
                &before_bytes,
                &mv.name,
                true,
            )?;
            let after_debt = symbol_debt(
                universe,
                &base,
                &manifests,
                &mv.new,
                &after_bytes,
                &mv.name,
                false,
            )?;
            let mut single_move = BTreeMap::new();
            single_move.insert(mv.old.clone(), mv.new.clone());
            let mut single_gone = BTreeSet::new();
            single_gone.insert(mv.old.clone());
            for ((code, owner, recorded), count) in before_debt {
                let key = if PATCH_CODES.contains(&code) {
                    retargeted(&recorded, &renames).unwrap_or(recorded)
                } else {
                    recorded
                };
                let Some((l_owner, l_key)) =
                    relocated(&owner, code, &key, &single_move, &single_gone)
                else {
                    continue;
                };
                let entry = tables
                    .get(&owner)
                    .and_then(|t| t.get(&code))
                    .and_then(|r| r.get(&key))
                    .cloned();
                let Some(entry) = entry else {
                    continue;
                };
                let after_count = after_debt
                    .get(&(code, l_owner.clone(), l_key.clone()))
                    .copied()
                    .unwrap_or(0);
                let amount = count.min(after_count).min(entry.count);
                if amount == 0 {
                    continue;
                }
                if let Some(rows) = tables.get_mut(&owner).and_then(|t| t.get_mut(&code)) {
                    if entry.count == amount {
                        rows.remove(&key);
                    } else {
                        rows.insert(
                            key.clone(),
                            DebtEntry {
                                count: entry.count - amount,
                                owner: entry.owner.clone(),
                                until: entry.until.clone(),
                            },
                        );
                    }
                }
                let target_rows = tables
                    .entry(l_owner.clone())
                    .or_default()
                    .entry(code)
                    .or_default();
                let delta = DebtEntry {
                    count: amount,
                    owner: entry.owner,
                    until: entry.until,
                };
                let combined = merged_entry(target_rows.get(&l_key), &delta);
                target_rows.insert(l_key.clone(), combined);
                lines.push(format!(
                    "{} {} => {} ({amount}, {})",
                    code.as_str(),
                    join_owner(&owner, &key),
                    join_owner(&l_owner, &l_key),
                    mv.name
                ));
            }
        }
    }

    let before_total: usize = baselines.values().map(total).sum();
    let after_total: usize = tables.values().map(total).sum();
    if after_total != before_total {
        return Err(format!(
            "carrying would change the recorded total ({before_total} -> {after_total})"
        ));
    }

    let manifest_dir_set: FxHashSet<&str> =
        universe.manifest_dirs.iter().map(String::as_str).collect();
    let mut created = Vec::new();
    let empty_table = DebtTable::new();
    for (owner, table) in &tables {
        let prev = baselines.get(owner).unwrap_or(&empty_table);
        if table != prev {
            let cleaned: DebtTable = table
                .iter()
                .filter(|(_, rows)| !rows.is_empty())
                .map(|(&c, r)| (c, r.clone()))
                .collect();
            if let Some(path) = write_baseline(universe, owner, &cleaned)?
                && !manifest_dir_set.contains(owner.as_str())
            {
                created.push(path);
            }
        }
    }

    let mut stdout = Vec::new();
    for line in &lines {
        stdout.push(format!("meizel: carried {line}"));
    }
    for path in &created {
        stdout.push(format!("meizel: created {path}"));
    }
    if let Some(notice) = created_notice(&created) {
        stdout.push(notice);
    }
    if lines.is_empty() {
        stdout.push(
            "meizel: nothing to carry: no renamed file, target or moved symbol has recorded debt"
                .to_string(),
        );
    }
    Ok((0, stdout, Vec::new()))
}

// ---------------------------------------------------------------------------
// Diff reporting & rule-diff replay (`debt_report.py` + `debt_rules.py`)
// ---------------------------------------------------------------------------

fn count_of_toml(value: &toml::Value) -> usize {
    if let Some(n) = value.as_integer() {
        return if n > 0 { n as usize } else { 0 };
    }
    if let Some(tbl) = value.as_table()
        && let Some(n) = tbl.get("count").and_then(toml::Value::as_integer)
    {
        return if n > 0 { n as usize } else { 0 };
    }
    0
}

fn cells_in(text: &str) -> BTreeMap<String, BTreeMap<String, usize>> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return BTreeMap::new();
    };
    let Some(table) = doc
        .as_table()
        .and_then(|t| t.get(TABLE_KEY))
        .and_then(toml::Value::as_table)
    else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (code, rows_val) in table {
        if let Some(rows) = rows_val.as_table() {
            let mut inner = BTreeMap::new();
            for (k, v) in rows {
                inner.insert(k.clone(), count_of_toml(v));
            }
            out.insert(code.clone(), inner);
        }
    }
    out
}

fn manifest_texts_at(
    universe: &Universe,
    git_ref: &str,
) -> Result<BTreeMap<String, String>, String> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref}: not a git ref"));
    }
    let listing = universe
        .run_git(&["ls-tree", "-r", "-z", "--name-only", git_ref])
        .map_err(|e| e.to_string())?;
    let paths: Vec<String> = listing
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .filter(|p| p.rsplit('/').next() == Some(MANIFEST))
        .map(str::to_string)
        .collect();
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut request = String::new();
    for p in &paths {
        request.push_str(&format!("{git_ref}:{p}\n"));
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&universe.root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run git cat-file: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(request.as_bytes())
            .map_err(|e| format!("git cat-file stdin failed: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("git cat-file wait failed: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git cat-file failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stream = output.stdout;
    let mut texts = BTreeMap::new();
    let mut pos = 0usize;
    for path in paths {
        let Some(rel_nl) = stream[pos..].iter().position(|&b| b == b'\n') else {
            return Err(format!("{git_ref}:{path}: cannot be read"));
        };
        let header = std::str::from_utf8(&stream[pos..pos + rel_nl])
            .map_err(|_| format!("{git_ref}:{path}: cannot be read"))?;
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != "blob" {
            return Err(format!("{git_ref}:{path}: cannot be read"));
        }
        let size: usize = parts[2]
            .parse()
            .map_err(|_| format!("{git_ref}:{path}: cannot be read"))?;
        let start = pos + rel_nl + 1;
        let end = start + size;
        if end > stream.len() {
            return Err(format!("{git_ref}:{path}: cannot be read"));
        }
        let text = String::from_utf8(stream[start..end].to_vec())
            .map_err(|e| format!("{git_ref}:{path}: non-UTF-8: {e}"))?;
        texts.insert(path, text);
        pos = end + 1;
    }
    Ok(texts)
}

fn totals_from_texts(texts: &BTreeMap<String, String>) -> BTreeMap<String, usize> {
    let mut totals = BTreeMap::new();
    for text in texts.values() {
        for (code, rows) in cells_in(text) {
            let sum: usize = rows.values().sum();
            *totals.entry(code).or_insert(0) += sum;
        }
    }
    totals
}

fn recorded_from_baselines(baselines: &Baselines) -> Recorded {
    let mut out = Recorded::new();
    for (owner, table) in baselines {
        let mut by_code = BTreeMap::new();
        for (&code, rows) in table {
            let mut inner = BTreeMap::new();
            for (k, e) in rows {
                inner.insert(k.clone(), e.count);
            }
            by_code.insert(code.as_str().to_string(), inner);
        }
        out.insert(owner.clone(), by_code);
    }
    out
}

fn recorded_from_texts(texts: &BTreeMap<String, String>) -> Recorded {
    let mut out = Recorded::new();
    for (path, text) in texts {
        let cells = cells_in(text);
        if !cells.is_empty() {
            out.insert(parent_of(path).to_string(), cells);
        }
    }
    out
}

fn recorded_totals(recorded: &Recorded) -> BTreeMap<String, usize> {
    let mut totals = BTreeMap::new();
    for table in recorded.values() {
        for (code, rows) in table {
            let sum: usize = rows.values().sum();
            *totals.entry(code.clone()).or_insert(0) += sum;
        }
    }
    totals
}

fn common_ancestor(universe: &Universe, git_ref: &str) -> Result<String, String> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref}: not a git ref"));
    }
    Ok(universe
        .run_git_text(&["merge-base", "HEAD", git_ref])
        .map_err(|e| e.to_string())?
        .trim()
        .to_string())
}

fn merge_recorded(started: &Recorded, now: &Recorded, change: &Recorded) -> Recorded {
    let owners: BTreeSet<&String> = started
        .keys()
        .chain(now.keys())
        .chain(change.keys())
        .collect();
    let mut merged = Recorded::new();
    for owner in owners {
        let mut codes = BTreeSet::new();
        for side in [started, now, change] {
            if let Some(t) = side.get(owner) {
                for c in t.keys() {
                    codes.insert(c);
                }
            }
        }
        let mut table = BTreeMap::new();
        for code in codes {
            let was = started.get(owner).and_then(|t| t.get(code));
            let stood = now.get(owner).and_then(|t| t.get(code));
            let mine = change.get(owner).and_then(|t| t.get(code));
            let mut keys = BTreeSet::new();
            for m in [was, stood, mine].into_iter().flatten() {
                for k in m.keys() {
                    keys.insert(k);
                }
            }
            let mut rows = BTreeMap::new();
            for key in keys {
                let changed = mine.and_then(|m| m.get(key)).copied().unwrap_or(0);
                let old_val = was.and_then(|m| m.get(key)).copied().unwrap_or(0);
                let now_val = stood.and_then(|m| m.get(key)).copied().unwrap_or(0);
                let landed = if changed != old_val { changed } else { now_val };
                if landed > 0 {
                    rows.insert(key.clone(), landed);
                }
            }
            if !rows.is_empty() {
                table.insert(code.clone(), rows);
            }
        }
        if !table.is_empty() {
            merged.insert(owner.clone(), table);
        }
    }
    merged
}

fn recorded_when_merged(
    universe: &Universe,
    git_ref: &str,
    base_texts: &BTreeMap<String, String>,
) -> Result<Recorded, String> {
    let ancestor = common_ancestor(universe, git_ref)?;
    let now = recorded_from_texts(base_texts);
    let ref_sha = universe
        .run_git_text(&["rev-parse", &format!("{git_ref}^{{commit}}")])
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    let started = if ancestor == ref_sha {
        now.clone()
    } else {
        recorded_from_texts(&manifest_texts_at(universe, &ancestor)?)
    };
    let change = recorded_from_baselines(&read_baselines(universe)?);
    Ok(merge_recorded(&started, &now, &change))
}

fn totals_diff(
    universe: &Universe,
    git_ref: &str,
    base_texts: &BTreeMap<String, String>,
) -> Result<(Vec<String>, bool), String> {
    let before = totals_from_texts(base_texts);
    let after = recorded_totals(&recorded_when_merged(universe, git_ref, base_texts)?);
    let codes: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let ref_short: String = git_ref.chars().take(12).collect();
    let mut lines = vec![format!(
        "{:<20}{ref_short:>14}{:>8}{:>8}",
        "code", "tree", "change"
    )];
    let mut grew = false;
    for code in codes {
        let b = before.get(code).copied().unwrap_or(0) as isize;
        let a = after.get(code).copied().unwrap_or(0) as isize;
        let delta = a - b;
        grew = grew || delta > 0;
        lines.push(format!("{code:<20}{b:>14}{a:>8}{delta:>+8}"));
    }
    let b_tot: isize = before.values().copied().sum::<usize>() as isize;
    let a_tot: isize = after.values().copied().sum::<usize>() as isize;
    lines.push(format!(
        "{:<20}{b_tot:>14}{a_tot:>8}{:>+8}",
        "total",
        a_tot - b_tot
    ));
    Ok((lines, grew))
}

fn patch_target_of(key: &str) -> &str {
    let after_hash = key.split_once('#').map_or("", |(_, r)| r);
    after_hash.split_once(' ').map_or("", |(_, t)| t)
}

fn collect_targets(
    tables: &[&BTreeMap<String, BTreeMap<String, usize>>],
) -> BTreeMap<(String, String), usize> {
    let patch_names: FxHashSet<&str> = PATCH_CODES.iter().map(|c| c.as_str()).collect();
    let mut counts = BTreeMap::new();
    for table in tables {
        for (code, rows) in *table {
            if patch_names.contains(code.as_str()) {
                for (key, &n) in rows {
                    *counts
                        .entry((code.clone(), patch_target_of(key).to_string()))
                        .or_insert(0) += n;
                }
            }
        }
    }
    counts
}

fn target_group(target: &str, prefixes: &[String], depth: usize) -> String {
    if !prefixes.is_empty() {
        return prefixes
            .iter()
            .filter(|p| target_under(target, p))
            .max_by_key(|p| p.len())
            .cloned()
            .unwrap_or_else(|| OTHER_GROUP.to_string());
    }
    target.split('.').take(depth).collect::<Vec<_>>().join(".")
}

fn by_target_lines(
    universe: &Universe,
    git_ref: &str,
    base_texts: &BTreeMap<String, String>,
    prefixes: &[String],
    depth: usize,
) -> Result<Vec<String>, String> {
    let before_cells: Vec<BTreeMap<String, BTreeMap<String, usize>>> =
        base_texts.values().map(|t| cells_in(t)).collect();
    let before_refs: Vec<&BTreeMap<String, BTreeMap<String, usize>>> =
        before_cells.iter().collect();
    let before = collect_targets(&before_refs);
    let after_rec = recorded_when_merged(universe, git_ref, base_texts)?;
    let after_refs: Vec<&BTreeMap<String, BTreeMap<String, usize>>> = after_rec.values().collect();
    let after = collect_targets(&after_refs);

    let mut groups: BTreeMap<(String, String), [usize; 2]> = BTreeMap::new();
    for ((code, target), &n) in &before {
        let entry = groups
            .entry((code.clone(), target_group(target, prefixes, depth)))
            .or_insert([0, 0]);
        entry[0] += n;
    }
    for ((code, target), &n) in &after {
        let entry = groups
            .entry((code.clone(), target_group(target, prefixes, depth)))
            .or_insert([0, 0]);
        entry[1] += n;
    }
    for prefix in prefixes {
        if !groups.keys().any(|(_, g)| g == prefix) {
            groups.insert(("-".to_string(), prefix.clone()), [0, 0]);
        }
    }

    let mut rows: Vec<((String, String), [usize; 2])> = groups
        .into_iter()
        .filter(|((_, group), [old, new])| old != new || prefixes.contains(group))
        .collect();
    rows.sort_by(|a, b| {
        let da = a.1[1] as isize - a.1[0] as isize;
        let db = b.1[1] as isize - b.1[0] as isize;
        da.cmp(&db)
            .then_with(|| a.0.1.cmp(&b.0.1))
            .then_with(|| a.0.0.cmp(&b.0.0))
    });
    let width = rows
        .iter()
        .map(|((_, g), _)| g.len())
        .max()
        .unwrap_or(0)
        .max("target".len());
    let ref_short: String = git_ref.chars().take(12).collect();
    let mut lines = vec![format!(
        "{:<width$}  {:<18}{ref_short:>12}{:>8}{:>8}",
        "target", "code", "tree", "change"
    )];
    for ((code, group), [old, new]) in rows {
        let delta = new as isize - old as isize;
        lines.push(format!(
            "{group:<width$}  {code:<18}{old:>12}{new:>8}{delta:>+8}"
        ));
    }
    let old_total: usize = before.values().sum();
    let new_total: usize = after.values().sum();
    let delta_total = new_total as isize - old_total as isize;
    lines.push(format!(
        "{:<width$}  {:<18}{old_total:>12}{new_total:>8}{delta_total:>+8}",
        "all patch debt", ""
    ));
    Ok(lines)
}

fn changed_under(
    universe: &Universe,
    git_ref: &str,
    pathspecs: &[&str],
) -> Result<Vec<String>, String> {
    if git_ref.starts_with('-') {
        return Err(format!("{git_ref}: not a git ref"));
    }
    let mut args = vec!["diff", "--name-only", "--no-renames", "-z", git_ref, "--"];
    args.extend_from_slice(pathspecs);
    let bytes = universe.run_git(&args).map_err(|e| e.to_string())?;
    Ok(bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok().map(str::to_string))
        .collect())
}

fn manifest_declarations(text: &str) -> toml::map::Map<String, toml::Value> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return toml::map::Map::new();
    };
    let Some(mut tbl) = doc.as_table().cloned() else {
        return toml::map::Map::new();
    };
    tbl.remove(TABLE_KEY);
    tbl
}

fn declaration_entries(value: &toml::Value) -> BTreeMap<String, toml::Value> {
    match value.as_table() {
        Some(tbl) => tbl.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        None => {
            let mut m = BTreeMap::new();
            m.insert("*".to_string(), value.clone());
            m
        }
    }
}

fn declarations_changed(universe: &Universe, base_texts: &BTreeMap<String, String>) -> Vec<String> {
    let mut after = BTreeMap::new();
    for path in &universe.files_sorted {
        if path.rsplit('/').next() == Some(MANIFEST) {
            after.insert(path.clone(), universe.load_text(path).unwrap_or_default());
        }
    }
    let paths: BTreeSet<&String> = base_texts.keys().chain(after.keys()).collect();
    let mut lines = Vec::new();
    for path in paths {
        let was = manifest_declarations(base_texts.get(path).map_or("", String::as_str));
        let now = manifest_declarations(after.get(path).map_or("", String::as_str));
        let tables: BTreeSet<&String> = was.keys().chain(now.keys()).collect();
        for table in tables {
            let old = was.get(table).map(declaration_entries).unwrap_or_default();
            let new = now.get(table).map(declaration_entries).unwrap_or_default();
            let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
            for key in keys {
                if let (Some(ov), Some(nv)) = (old.get(key), new.get(key))
                    && ov == nv
                {
                    continue;
                }
                let sign = if !old.contains_key(key) {
                    "+"
                } else if !new.contains_key(key) {
                    "-"
                } else {
                    "~"
                };
                lines.push(format!("{path} [{table}] {key} {sign}"));
            }
        }
    }
    lines
}

fn measurement_lines(
    universe: &Universe,
    git_ref: &str,
    extra: &[String],
    changed_decls: &[String],
) -> Result<Vec<String>, String> {
    let mut entries: Vec<String> = policy_diff_lines(universe, git_ref)?
        .into_iter()
        .map(|l| format!("{POLICY} {l}"))
        .collect();
    if entries.is_empty() && !changed_under(universe, git_ref, &[POLICY])?.is_empty() {
        entries.push(POLICY.to_string());
    }
    let mut lines = Vec::new();
    if !extra.is_empty() {
        let specs: Vec<&str> = extra.iter().map(String::as_str).collect();
        lines.extend(changed_under(universe, git_ref, &specs)?);
    }
    lines.extend(changed_decls.iter().cloned());
    lines.extend(entries);
    Ok(lines)
}

// ---------------------------------------------------------------------------
// Manifest text helpers for snapshot replay (`manifest_text.py` + `sync.py` + `declare.py`)
// ---------------------------------------------------------------------------

fn mt_unquote(key: &str) -> &str {
    if (key.starts_with('"') && key.ends_with('"'))
        || (key.starts_with('\'') && key.ends_with('\''))
    {
        &key[1..key.len() - 1]
    } else {
        key
    }
}

fn mt_entry_end(lines: &[&str], start: usize) -> usize {
    let quoted_re = Regex::new(r#""[^"]*"|'[^']*'"#).unwrap();
    let mut depth = 0isize;
    for (idx, line) in lines.iter().enumerate().skip(start) {
        let stripped = quoted_re.replace_all(line, "");
        let code = stripped.split('#').next().unwrap_or("");
        for ch in code.chars() {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            return idx;
        }
    }
    lines.len().saturating_sub(1)
}

fn mt_items(block: &str) -> Vec<String> {
    let (Some(open), Some(close)) = (block.find('['), block.rfind(']')) else {
        return Vec::new();
    };
    let body = &block[open + 1..close];
    let uncommented: String = body
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let re = Regex::new(r#""([^"]*)"|'([^']*)'"#).unwrap();
    re.captures_iter(&uncommented)
        .filter_map(|c| {
            c.get(1)
                .or_else(|| c.get(2))
                .map(|m| m.as_str().to_string())
        })
        .collect()
}

fn mt_line(prefix: &str, key: Option<&str>, values: &[String]) -> String {
    let listing: Vec<String> = values
        .iter()
        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| format!("\"{v}\"")))
        .collect();
    match key {
        Some(k) => {
            let qk = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
            format!("{prefix}{qk} = [{}]", listing.join(", "))
        }
        None => format!("{prefix}exports = [{}]", listing.join(", ")),
    }
}

fn mt_section_bounds(lines: &[&str], section: &str) -> Option<(usize, usize)> {
    let header_re = Regex::new(r"^\s*\[([\w.-]+)\]\s*(?:#.*)?$").unwrap();
    for (idx, line) in lines.iter().enumerate() {
        if let Some(cap) = header_re.captures(line)
            && &cap[1] == section
        {
            let end = lines
                .iter()
                .enumerate()
                .skip(idx + 1)
                .find(|(_, l)| header_re.is_match(l))
                .map_or(lines.len(), |(i, _)| i);
            return Some((idx + 1, end));
        }
    }
    None
}

fn mt_append_table(lines: &[String], block: &[String]) -> String {
    let debt_re = Regex::new(r"^\s*\[\s*debt\b").unwrap();
    let debt_pos = lines
        .iter()
        .position(|x| debt_re.is_match(x))
        .unwrap_or(lines.len());
    let mut before = lines[..debt_pos].to_vec();
    while before.last().is_some_and(|l| l.trim().is_empty()) {
        before.pop();
    }
    let after = &lines[debt_pos..];
    let mut out = before;
    if !out.is_empty() {
        out.push(String::new());
    }
    out.extend(block.iter().cloned());
    if !after.is_empty() {
        out.push(String::new());
        out.extend(after.iter().cloned());
    }
    format!("{}\n", out.join("\n"))
}

fn mt_set_purity(
    text: &str,
    declarations: &BTreeMap<String, String>,
    reasons: &BTreeMap<String, String>,
) -> String {
    let header_re = Regex::new(r"^\s*\[([\w.-]+)\]\s*(?:#.*)?$").unwrap();
    let purity_assign = Regex::new(r"^\s*purity\s*=").unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let top = lines
        .iter()
        .position(|l| header_re.is_match(l))
        .unwrap_or(lines.len());
    for idx in (0..top).rev() {
        if purity_assign.is_match(&lines[idx]) {
            lines.remove(idx);
        }
    }
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    if let Some((start, end)) = mt_section_bounds(&refs, "purity") {
        lines.drain(start - 1..end);
    }
    if declarations.is_empty() {
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        return if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
    }
    let mut block = vec!["[purity]".to_string()];
    for (name, declared) in declarations {
        let qn = serde_json::to_string(name).unwrap_or_else(|_| format!("\"{name}\""));
        let val = if declared == "off" {
            let why_raw = reasons
                .get(name)
                .filter(|s| !s.is_empty())
                .map_or(RESTORED_WHY, String::as_str);
            let qw = serde_json::to_string(why_raw).unwrap_or_else(|_| format!("\"{why_raw}\""));
            format!("{{ mode = \"off\", why = {qw} }}")
        } else {
            serde_json::to_string(declared).unwrap_or_else(|_| format!("\"{declared}\""))
        };
        block.push(format!("{qn} = {val}"));
    }
    mt_append_table(&lines, &block)
}

fn mt_remove_entries(
    text: &str,
    removals: &BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
) -> Result<String, String> {
    let header_re = Regex::new(r"^\s*\[([\w.-]+)\]\s*(?:#.*)?$").unwrap();
    let entry_re = Regex::new(r#"^(\s*)("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*\["#).unwrap();
    let ext_re = Regex::new(r#"^\s*("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*["']"#).unwrap();
    let keyed_re = Regex::new(r#"^\s*("[^"]*"|'[^']*'|[\w.-]+)\s*="#).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        if let Some(cap) = header_re.captures(line) {
            section = cap[1].to_string();
        }
        let keyed_match = if matches!(section.as_str(), "state" | "roots" | "purity") {
            keyed_re.captures(line)
        } else if matches!(section.as_str(), "external" | "dynamic-attrs") {
            ext_re.captures(line)
        } else {
            None
        };
        if let Some(cap) = keyed_match
            && removals
                .get(&section)
                .is_some_and(|m| m.contains_key(mt_unquote(&cap[1])))
        {
            idx += 1;
            continue;
        }
        if let Some(cap) = entry_re.captures(line)
            && let Some(sec_map) = removals.get(&section)
        {
            let end = mt_entry_end(&lines, idx);
            let key = mt_unquote(&cap[2]);
            if let Some(drop) = sec_map.get(key) {
                let block = lines[idx..=end].join("\n");
                let kept: Vec<String> = mt_items(&block)
                    .into_iter()
                    .filter(|item| !drop.contains(item))
                    .collect();
                if !kept.is_empty() && !drop.contains("*") {
                    out.push(format!(
                        "{}{} = [{}]",
                        &cap[1],
                        &cap[2],
                        kept.iter()
                            .map(|s| format!("\"{s}\""))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            } else {
                out.extend(lines[idx..=end].iter().map(|s| (*s).to_string()));
            }
            idx = end + 1;
            continue;
        }
        out.push(line.to_string());
        idx += 1;
    }
    let mut kept: Vec<String> = Vec::new();
    for (pos, line) in out.iter().enumerate() {
        if header_re.is_match(line) {
            let following = out[pos + 1..]
                .iter()
                .find(|x| !x.trim().is_empty() && !x.trim().starts_with('#'));
            if following.is_none() || following.is_some_and(|f| header_re.is_match(f)) {
                continue;
            }
        }
        kept.push(line.clone());
    }
    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    if kept
        .iter()
        .any(|x| !x.trim().is_empty() && !x.trim().starts_with('#'))
    {
        Ok(format!("{}\n", kept.join("\n")))
    } else {
        Ok(String::new())
    }
}

fn mt_add_uses(text: &str, additions: &BTreeMap<String, BTreeSet<String>>) -> String {
    let entry_re = Regex::new(r#"^(\s*)("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*\["#).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let bounds = {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        mt_section_bounds(&refs, "uses")
    };
    let Some((start, end)) = bounds else {
        let mut block = vec!["[uses]".to_string()];
        for (k, vs) in additions {
            let sorted: Vec<String> = vs.iter().cloned().collect();
            block.push(mt_line("", Some(k), &sorted));
        }
        return mt_append_table(&lines, &block);
    };
    let mut pending = additions.clone();
    let entries = {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let mut found: Vec<(String, usize, usize)> = Vec::new();
        let mut idx = start;
        while idx < end {
            if let Some(cap) = entry_re.captures(&lines[idx]) {
                let last = mt_entry_end(&refs, idx);
                found.push((mt_unquote(&cap[2]).to_string(), idx, last));
                idx = last + 1;
            } else {
                idx += 1;
            }
        }
        found
    };
    for (key, first, last) in entries.into_iter().rev() {
        if let Some(add_vals) = pending.remove(&key) {
            let block = lines[first..=last].join("\n");
            let mut merged: BTreeSet<String> = mt_items(&block).into_iter().collect();
            merged.extend(add_vals);
            let indent = entry_re
                .captures(&lines[first])
                .map_or("", |c| c.get(1).map_or("", |m| m.as_str()))
                .to_string();
            let sorted: Vec<String> = merged.into_iter().collect();
            lines.splice(first..=last, [mt_line(&indent, Some(&key), &sorted)]);
        }
    }
    for (key, vals) in pending {
        let (s, entries) = {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            let (s, e) = mt_section_bounds(&refs, "uses").unwrap_or((lines.len(), lines.len()));
            let mut found: Vec<(String, usize, usize)> = Vec::new();
            let mut i = s;
            while i < e {
                if let Some(cap) = entry_re.captures(&lines[i]) {
                    let last = mt_entry_end(&refs, i);
                    found.push((mt_unquote(&cap[2]).to_string(), i, last));
                    i = last + 1;
                } else {
                    i += 1;
                }
            }
            (s, found)
        };
        let pos = entries
            .iter()
            .find(|(k, _, _)| k > &key)
            .map(|(_, first, _)| *first)
            .unwrap_or_else(|| entries.last().map_or(s, |(_, _, last)| last + 1));
        let sorted: Vec<String> = vals.into_iter().collect();
        lines.insert(pos, mt_line("", Some(&key), &sorted));
    }
    format!("{}\n", lines.join("\n"))
}

fn mt_add_exports(text: &str, names: &BTreeSet<String>) -> String {
    let header_re = Regex::new(r"^\s*\[([\w.-]+)\]\s*(?:#.*)?$").unwrap();
    let exp_re = Regex::new(r"^exports\s*=\s*\[").unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let top = lines
        .iter()
        .position(|l| header_re.is_match(l))
        .unwrap_or(lines.len());
    for idx in 0..top {
        if exp_re.is_match(&lines[idx]) {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            let last = mt_entry_end(&refs, idx);
            let block = lines[idx..=last].join("\n");
            let mut merged: BTreeSet<String> = mt_items(&block).into_iter().collect();
            merged.extend(names.iter().cloned());
            let sorted: Vec<String> = merged.into_iter().collect();
            lines.splice(idx..=last, [mt_line("", None, &sorted)]);
            return format!("{}\n", lines.join("\n"));
        }
    }
    let sorted: Vec<String> = names.iter().cloned().collect();
    let row = mt_line("", None, &sorted);
    if lines.is_empty() {
        format!("{row}\n")
    } else {
        let mut out = vec![row, String::new()];
        out.extend(lines);
        format!("{}\n", out.join("\n"))
    }
}

fn normalize_purity_text(text: &str) -> Option<String> {
    let doc: toml::Value = toml::from_str(text).ok()?;
    let raw = doc.as_table()?.get("purity")?;
    if let Some(s) = raw.as_str() {
        if s == "strict-to-be" {
            let mut decls = BTreeMap::new();
            decls.insert(".".to_string(), "ratchet".to_string());
            return Some(mt_set_purity(text, &decls, &BTreeMap::new()));
        }
        return None;
    }
    let tbl = raw.as_table()?;
    let mut decls = BTreeMap::new();
    let mut reasons = BTreeMap::new();
    let mut changed = false;
    for (key, value) in tbl {
        if let Some(s) = value.as_str() {
            if s == "strict" || s == "ratchet" {
                decls.insert(key.clone(), s.to_string());
                reasons.insert(key.clone(), String::new());
            } else if s == "strict-to-be" {
                decls.insert(key.clone(), "ratchet".to_string());
                reasons.insert(key.clone(), String::new());
                changed = true;
            } else {
                return None;
            }
        } else if let Some(ft) = value.as_table()
            && ft.len() == 2
            && let Some(mode) = ft.get("mode").and_then(toml::Value::as_str)
            && matches!(mode, "off" | "none")
            && let Some(why) = ft
                .get("why")
                .and_then(toml::Value::as_str)
                .map(str::trim)
                .filter(|w| !w.is_empty())
        {
            decls.insert(key.clone(), "off".to_string());
            reasons.insert(key.clone(), why.to_string());
            if mode == "none" {
                changed = true;
            }
        } else {
            return None;
        }
    }
    if changed {
        Some(mt_set_purity(text, &decls, &reasons))
    } else {
        None
    }
}

fn prepare_policy_snapshot(universe: &Universe) -> Result<(), String> {
    if universe.files.contains(POLICY) {
        let text = universe.load_text(POLICY).unwrap_or_default();
        let (snapshot, problems) = parse_policy_full(&text, true);
        if let Some(first) = problems.first() {
            return Err(format!(
                "cannot read the manifests of snapshot: {POLICY}: {first}"
            ));
        }
        let (declared, _) = parse_policy_full(&text, false);
        let mut header_lines = Vec::new();
        for (rule, shapes) in &snapshot.sections {
            if declared.sections.contains_key(rule) {
                continue;
            }
            header_lines.push(format!("[sections.{rule}]"));
            for (section, shape) in shapes {
                header_lines.push(format!("\"{section}\" = \"{}\"", shape.as_str()));
            }
            header_lines.push(String::new());
        }
        if !header_lines.is_empty() {
            let updated = format!("{}\n{text}", header_lines.join("\n"));
            universe
                .write_text(POLICY, &updated)
                .map_err(|e| e.to_string())?;
        }
    }
    let mut writes = BTreeMap::new();
    for rel in &universe.files_sorted {
        if rel.rsplit('/').next() != Some(MANIFEST) {
            continue;
        }
        let text = universe.load_text(rel).unwrap_or_default();
        if let Some(rewritten) = normalize_purity_text(&text) {
            writes.insert(universe.root.join(rel), rewritten);
        }
    }
    if !writes.is_empty() {
        universe
            .apply_writes(&writes, &[])
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn regenerate_role_regions(universe: &Universe) -> Result<(), String> {
    if !has_file(&universe.root, MANIFEST) {
        return Ok(());
    }
    let root_text = universe.load_text(MANIFEST).unwrap_or_default();
    let Ok(doc) = toml::from_str::<toml::Value>(&root_text) else {
        return Ok(());
    };
    let Some(roles_val) = doc.as_table().and_then(|t| t.get("roles")) else {
        return Ok(());
    };
    let (declared, problems) = crate::roles::check_table(roles_val);
    if !problems.is_empty() {
        return Ok(());
    }
    let begin_re = Regex::new(&format!(
        r"^(?P<indent>\s*)#\s*{ROLE_MARKER}\s+BEGIN\s+(?P<format>\S+)\s+(?P<roles>.+?)\s*$"
    ))
    .unwrap();
    let end_re = Regex::new(&format!(r"^\s*#\s*{ROLE_MARKER}\s+END\s*$")).unwrap();
    let candidates = universe.grep_files(ROLE_MARKER, ROLE_TEXT_SUFFIXES);
    let mut writes = BTreeMap::new();
    for path in candidates {
        let Ok(text) = universe.load_text(&path) else {
            continue;
        };
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let mut open: Option<(usize, String, String, Vec<String>)> = None;
        let mut regions = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            let num = idx + 1;
            if let Some(cap) = begin_re.captures(line) {
                if let Some((start, _, _, _)) = open {
                    return Err(format!(
                        "{path}:{num}: a region begins inside the one at {start}"
                    ));
                }
                open = Some((
                    num,
                    cap["indent"].to_string(),
                    cap["format"].to_string(),
                    cap["roles"]
                        .split_whitespace()
                        .map(str::to_string)
                        .collect(),
                ));
            } else if end_re.is_match(line) {
                let Some((start, indent, format, roles)) = open.take() else {
                    return Err(format!("{path}:{num}: END without BEGIN"));
                };
                regions.push((start, num, indent, format, roles));
            }
        }
        if let Some((start, _, _, _)) = open {
            return Err(format!("{path}:{start}: BEGIN without END"));
        }
        if regions.is_empty() {
            continue;
        }
        for (begin, end, indent, format, roles) in regions.into_iter().rev() {
            let role_refs: Vec<&str> = roles.iter().map(String::as_str).collect();
            let names = select_packages(&declared, &role_refs);
            let rendered: Vec<String> = match format.as_str() {
                "names" => names.iter().map(|n| format!("{indent}\"{n}\",")).collect(),
                "testpaths" => {
                    let test_pkgs = select_packages(&declared, &["tests"]);
                    names
                        .iter()
                        .map(|n| {
                            if test_pkgs.contains(n) {
                                format!("{indent}\"{n}\",")
                            } else {
                                format!("{indent}\"{n}/**/tests\",")
                            }
                        })
                        .collect()
                }
                "dirs" => names.iter().map(|n| format!("{indent}{n}/")).collect(),
                "regex-names" => {
                    let joined = if names.is_empty() {
                        "(?!)".to_string()
                    } else {
                        names.join("|")
                    };
                    vec![format!("{indent}{joined}")]
                }
                other => {
                    return Err(format!(
                        "{path}:{begin}: unknown generated format {}",
                        py_repr(other)
                    ));
                }
            };
            lines.splice(begin..end.saturating_sub(1), rendered);
        }
        let updated = if text.ends_with('\n') {
            format!("{}\n", lines.join("\n"))
        } else {
            lines.join("\n")
        };
        if updated != text {
            writes.insert(universe.root.join(&path), updated);
        }
    }
    if !writes.is_empty() {
        universe
            .apply_writes(&writes, &[])
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn manifest_diagnostics(universe: &Universe) -> Result<Vec<Diagnostic>, String> {
    let (policy, mut diags) = load_policy(universe);
    let (manifests, m_diags) = load_manifests(universe, &policy.state_kinds);
    diags.extend(m_diags);
    diags.extend(check_policy(&manifests, &policy));
    diags.extend(ledger::legal_read_recorded(&manifests));
    diags.extend(approval_problems(&policy));
    let mut seen_readers = FxHashSet::default();
    for kind in policy.reader_kinds() {
        for name in policy.reasons("ambient-readers", &kind).keys() {
            let trimmed = name.strip_suffix("()").unwrap_or(name);
            let msg = if !trimmed.contains('.') {
                Some(format!(
                    "[ambient-readers.{kind}] {} must be qualified, as in `pkg.module.name()` or `pkg.module.NAME`",
                    py_repr(name)
                ))
            } else if !seen_readers.insert(name.clone()) {
                Some(format!(
                    "[ambient-readers.{kind}] {} is listed under more than one kind: a reader has one kind",
                    py_repr(name)
                ))
            } else {
                None
            };
            if let Some(m) = msg {
                diags.push(Diagnostic::plain(
                    POLICY,
                    policy.line_of(name, None),
                    Code::PolicySyntax,
                    m,
                ));
            }
        }
        for name in policy.unless_for("ambient-readers", &kind).keys() {
            if !name.ends_with("()") {
                diags.push(Diagnostic::plain(
                    POLICY,
                    policy.line_of(name, None),
                    Code::PolicySyntax,
                    format!(
                        "[ambient-readers.{kind}] {} is not a call: `unless` spares the read a call makes, so list it as `{name}()` or drop the clause",
                        py_repr(name)
                    ),
                ));
            }
        }
    }
    let root_roles = manifests.get("").map(|m| &m.roles);
    let empty_roles = BTreeMap::new();
    let py_texts: FxHashMap<String, String> = universe
        .files_ending(&[".py"])
        .into_iter()
        .filter_map(|p| universe.load_text(&p).ok().map(|t| (p, t)))
        .collect();
    diags.extend(check_roles(
        universe,
        root_roles.unwrap_or(&empty_roles),
        None,
        &py_texts,
    )?);
    Ok(diags)
}

fn refuse_unreadable(diagnostics: &[Diagnostic], git_ref: &str) -> Result<(), String> {
    let unreadable: Vec<String> = diagnostics
        .iter()
        .filter(|d| UNREADABLE_CODES.contains(&d.code))
        .take(5)
        .map(Diagnostic::render)
        .collect();
    if !unreadable.is_empty() {
        return Err(format!(
            "this checker cannot read the manifests of {git_ref}, so it cannot say what the new rules find there:\n{}",
            unreadable.join("\n")
        ));
    }
    Ok(())
}

fn is_tracked_in_dir(universe: &Universe, directory: &str, relative: &str) -> bool {
    if relative.is_empty() {
        return false;
    }
    let parts: Vec<&str> = relative.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
        || parts.last() == Some(&MANIFEST)
    {
        return false;
    }
    let full = join_owner(directory, relative);
    universe.files.contains(&full) || universe.dirs.contains(&full)
}

fn collect_dangling(
    universe: &Universe,
    directory: &str,
    text: &str,
) -> Vec<(String, String, Option<String>)> {
    let Ok(doc) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    let Some(root_tbl) = doc.as_table() else {
        return Vec::new();
    };
    let children: FxHashSet<&str> = universe
        .children
        .get(directory)
        .map(|v| v.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let mut dangling = Vec::new();
    if let Some(arr) = root_tbl.get("exports").and_then(toml::Value::as_array) {
        for item in arr {
            if let Some(name) = item.as_str()
                && !is_private_module(name)
                && !children.contains(name)
            {
                dangling.push(("exports".to_string(), String::new(), Some(name.to_string())));
            }
        }
    }
    if let Some(tbl) = root_tbl.get("uses").and_then(toml::Value::as_table) {
        for (key, val) in tbl {
            let key_ok =
                children.contains(key.as_str()) || is_tracked_in_dir(universe, directory, key);
            if !key_ok {
                dangling.push(("uses".to_string(), key.clone(), None));
                continue;
            }
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(target) = item.as_str()
                        && first_component(target) != first_component(key)
                        && !children.contains(target)
                        && !is_tracked_in_dir(universe, directory, target)
                    {
                        dangling.push(("uses".to_string(), key.clone(), Some(target.to_string())));
                    }
                }
            }
        }
    }
    if let Some(tbl) = root_tbl.get("loads").and_then(toml::Value::as_table) {
        for (key, val) in tbl {
            if !children.contains(key.as_str()) {
                dangling.push(("loads".to_string(), key.clone(), None));
                continue;
            }
            if let Some(arr) = val.as_array() {
                for item in arr {
                    if let Some(target) = item.as_str()
                        && !universe.dirs.contains(target)
                    {
                        dangling.push(("loads".to_string(), key.clone(), Some(target.to_string())));
                    }
                }
            }
        }
    }
    for section in ["external", "dynamic-attrs"] {
        if let Some(tbl) = root_tbl.get(section).and_then(toml::Value::as_table) {
            for key in tbl.keys() {
                if SOURCE_EXTENSIONS.iter().any(|ext| key.ends_with(ext))
                    && !children.contains(key.as_str())
                {
                    dangling.push((section.to_string(), key.clone(), None));
                }
            }
        }
    }
    for section in ["state", "roots"] {
        if let Some(tbl) = root_tbl.get(section).and_then(toml::Value::as_table) {
            for key in tbl.keys() {
                if SOURCE_EXTENSIONS.iter().any(|ext| key.ends_with(ext))
                    && !key.contains('/')
                    && !children.contains(key.as_str())
                {
                    dangling.push((section.to_string(), key.clone(), None));
                }
            }
        }
    }
    if let Some(tbl) = root_tbl.get("purity").and_then(toml::Value::as_table) {
        for key in tbl.keys() {
            if key != "." && !children.contains(key.as_str()) {
                dangling.push(("purity".to_string(), key.clone(), None));
            }
        }
    }
    dangling
}

fn prune_declarations(root: &Path) -> Result<Analysis, String> {
    loop {
        let u = Universe::from_repo(root).map_err(|e| e.to_string())?;
        let analysis = engine::analyze(&u, None)?;
        let (loaders, _, _) = declared_sites(&analysis.manifests);
        let se = stale_edges(&analysis.manifests, &analysis.needed);
        let sl = stale_sites(&analysis.scans, &loaders, None);
        let (_, sx) = stale_exports(&analysis.manifests, &analysis.projections);
        let mut removals: BTreeMap<String, BTreeMap<String, BTreeMap<String, BTreeSet<String>>>> =
            BTreeMap::new();
        for (dir, cf, ct) in se {
            removals
                .entry(dir)
                .or_default()
                .entry("uses".to_string())
                .or_default()
                .entry(cf)
                .or_default()
                .insert(ct);
        }
        for (dir, name) in sl {
            removals
                .entry(dir)
                .or_default()
                .entry("loads".to_string())
                .or_default()
                .entry(name)
                .or_default()
                .insert("*".to_string());
        }
        for (dir, child) in sx {
            removals
                .entry(dir)
                .or_default()
                .entry(String::new())
                .or_default()
                .entry("exports".to_string())
                .or_default()
                .insert(child);
        }
        for dir in &u.manifest_dirs {
            let text = manifest_text_or_empty(root, dir);
            for (section, key, target) in collect_dangling(&u, dir, &text) {
                let sec_key = if section == "exports" {
                    String::new()
                } else {
                    section
                };
                let entry_key = if key.is_empty() {
                    "exports".to_string()
                } else {
                    key
                };
                let drop_val = target.unwrap_or_else(|| "*".to_string());
                removals
                    .entry(dir.clone())
                    .or_default()
                    .entry(sec_key)
                    .or_default()
                    .entry(entry_key)
                    .or_default()
                    .insert(drop_val);
            }
        }
        if removals.is_empty() {
            return Ok(analysis);
        }
        let mut writes = BTreeMap::new();
        let mut deletes = Vec::new();
        for (dir, sections) in removals {
            let rel = manifest_path(&dir);
            let before = manifest_text_or_empty(root, &dir);
            let updated = mt_remove_entries(&before, &sections)?;
            if updated == before {
                return Err(format!(
                    "{rel}: cannot remove {sections:?}; edit it by hand"
                ));
            }
            let full = root.join(&rel);
            if updated.is_empty() {
                deletes.push(full);
            } else {
                writes.insert(full, updated);
            }
        }
        u.apply_writes(&writes, &deletes)
            .map_err(|e| e.to_string())?;
    }
}

fn declare_all(root: &Path, analysis: &Analysis) -> Result<bool, String> {
    let mut graphs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut pairs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (dir, m) in &analysis.manifests {
        let mut g: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut p = Vec::new();
        for (cf, cts) in &m.uses {
            let set = g.entry(first_component(cf).to_string()).or_default();
            for ct in cts {
                set.insert(first_component(ct).to_string());
                p.push((cf.clone(), ct.clone()));
            }
        }
        graphs.insert(dir.clone(), g);
        pairs.insert(dir.clone(), p);
    }
    let mut ordered: Vec<&Projection> = analysis
        .projections
        .iter()
        .filter(|p| !p.exempt())
        .collect();
    ordered.sort_by(|a, b| {
        a.lca
            .cmp(&b.lca)
            .then_with(|| a.cf.cmp(&b.cf))
            .then_with(|| a.ct.cmp(&b.ct))
            .then_with(|| a.fact.src.cmp(&b.fact.src))
            .then_with(|| a.fact.line.cmp(&b.fact.line))
    });
    let mut plan_uses: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut plan_exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for proj in ordered {
        let (src, dst) = proj.relative();
        let dir_pairs = pairs.entry(proj.lca.clone()).or_default();
        let covered = dir_pairs
            .iter()
            .any(|(s, d)| within(src, s) && within(dst, d));
        let (edge, blocked_reason) = if covered {
            (None, None)
        } else {
            let narrowed: Vec<(String, String)> = dir_pairs
                .iter()
                .filter(|(s, d)| first_component(s) == proj.cf && first_component(d) == proj.ct)
                .cloned()
                .collect();
            if narrowed.is_empty() {
                (Some((proj.cf.clone(), proj.ct.clone())), None)
            } else {
                let authorised: Vec<&String> = narrowed
                    .iter()
                    .filter(|(s, _)| within(src, s))
                    .map(|(s, _)| s)
                    .collect();
                if let Some(source) = authorised.iter().max_by_key(|s| s.len()) {
                    let depth = narrowed
                        .iter()
                        .filter(|(s, _)| s == *source)
                        .map(|(_, d)| d.split('/').count())
                        .max()
                        .unwrap_or(1);
                    let target = dst.split('/').take(depth).collect::<Vec<_>>().join("/");
                    (Some(((*source).clone(), target)), None)
                } else {
                    (None, Some("narrowed"))
                }
            }
        };
        let last = proj.steps.len().saturating_sub(1);
        let mut missing_exports = Vec::new();
        for (pos, (dir, child)) in proj.steps.iter().enumerate() {
            if DOOR_FILES.contains(&child.as_str()) && pos == last {
                continue;
            }
            let in_manifest = analysis
                .manifests
                .get(dir)
                .is_some_and(|m| m.export_set.contains(child.as_str()));
            let in_plan = plan_exports
                .get(dir)
                .is_some_and(|s| s.contains(child.as_str()));
            if !in_manifest && !in_plan {
                missing_exports.push((dir.clone(), child.clone()));
            }
        }
        if edge.is_none() && blocked_reason.is_none() && missing_exports.is_empty() {
            continue;
        }
        let has_private_name = proj
            .fact
            .names
            .iter()
            .any(|n| n.starts_with('_') && !(n.starts_with("__") && n.ends_with("__")));
        let has_private_mod = proj.steps.iter().enumerate().any(|(pos, (_, child))| {
            is_private_module(child) && !(DOOR_FILES.contains(&child.as_str()) && pos == last)
        });
        let closes_cycle = edge
            .as_ref()
            .is_some_and(|(s, t)| s == &proj.cf && t == &proj.ct)
            && {
                let g: BTreeMap<String, Vec<String>> = graphs
                    .get(&proj.lca)
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
                            .collect()
                    })
                    .unwrap_or_default();
                reachable(&g, &proj.ct).contains(&proj.cf)
            };
        if blocked_reason.is_some() || has_private_name || has_private_mod || closes_cycle {
            continue;
        }
        if let Some((s, t)) = edge {
            graphs
                .entry(proj.lca.clone())
                .or_default()
                .entry(proj.cf.clone())
                .or_default()
                .insert(proj.ct.clone());
            dir_pairs.push((s.clone(), t.clone()));
            plan_uses
                .entry(proj.lca.clone())
                .or_default()
                .entry(s)
                .or_default()
                .insert(t);
        }
        for (dir, child) in missing_exports {
            plan_exports.entry(dir).or_default().insert(child);
        }
    }
    if plan_uses.is_empty() && plan_exports.is_empty() {
        return Ok(false);
    }
    let dirs: BTreeSet<String> = plan_uses
        .keys()
        .chain(plan_exports.keys())
        .cloned()
        .collect();
    let mut writes = BTreeMap::new();
    for dir in dirs {
        let rel = manifest_path(&dir);
        let mut after = manifest_text_or_empty(root, &dir);
        if let Some(uses) = plan_uses.get(&dir) {
            after = mt_add_uses(&after, uses);
        }
        if let Some(exports) = plan_exports.get(&dir) {
            after = mt_add_exports(&after, exports);
        }
        let parsed: toml::Value = toml::from_str(&after)
            .map_err(|_| format!("{rel}: the declarations cannot be written; edit by hand"))?;
        if let Some(uses) = plan_uses.get(&dir) {
            let written = parsed
                .as_table()
                .and_then(|t| t.get("uses"))
                .and_then(toml::Value::as_table);
            for (cf, cts) in uses {
                let got: FxHashSet<&str> = written
                    .and_then(|t| t.get(cf))
                    .and_then(toml::Value::as_array)
                    .map(|arr| arr.iter().filter_map(toml::Value::as_str).collect())
                    .unwrap_or_default();
                if !cts.iter().all(|c| got.contains(c.as_str())) {
                    return Err(format!(
                        "{rel}: the declarations cannot be written; edit by hand"
                    ));
                }
            }
        }
        if let Some(exports) = plan_exports.get(&dir) {
            let got: FxHashSet<&str> = parsed
                .as_table()
                .and_then(|t| t.get("exports"))
                .and_then(toml::Value::as_array)
                .map(|arr| arr.iter().filter_map(toml::Value::as_str).collect())
                .unwrap_or_default();
            if !exports.iter().all(|e| got.contains(e.as_str())) {
                return Err(format!(
                    "{rel}: the declarations cannot be written; edit by hand"
                ));
            }
        }
        writes.insert(root.join(&rel), after);
    }
    let u = Universe::from_repo(root).map_err(|e| e.to_string())?;
    u.apply_writes(&writes, &[]).map_err(|e| e.to_string())?;
    Ok(true)
}

fn regenerated_baselines(root: &Path, git_ref: &str) -> Result<Baselines, String> {
    let analysis = prune_declarations(root)?;
    refuse_unreadable(&analysis.diagnostics, git_ref)?;
    let u1 = Universe::from_repo(root).map_err(|e| e.to_string())?;
    let lowered = prune_debt(&u1, Some(&analysis))?;
    let mut cached_analysis = if lowered.is_empty() {
        Some(analysis)
    } else {
        None
    };
    let fresh_u;
    let decl_ref = match cached_analysis {
        Some(ref a) => a,
        None => {
            fresh_u = Universe::from_repo(root).map_err(|e| e.to_string())?;
            cached_analysis = Some(engine::analyze(&fresh_u, None)?);
            cached_analysis.as_ref().unwrap()
        }
    };
    let declared = declare_all(root, decl_ref)?;
    let u2 = Universe::from_repo(root).map_err(|e| e.to_string())?;
    if declared {
        stage_all(&u2)?;
        cached_analysis = None;
    }
    let u3 = Universe::from_repo(root).map_err(|e| e.to_string())?;
    let naming = Naming {
        owner: "",
        until: "",
        today: "",
    };
    let (_, created, _) = record_debt(&u3, &[String::new()], cached_analysis.as_ref(), &naming)?;
    if !created.is_empty() {
        stage_all(&u3)?;
    }
    let u4 = Universe::from_repo(root).map_err(|e| e.to_string())?;
    let mut baselines = read_baselines(&u4)?;
    if !created.is_empty() || baselines.values().any(|t| t.contains_key(&Code::CycleEdge)) {
        record_debt(&u4, &[String::new()], None, &naming)?;
        stage_all(&u4)?;
        let u5 = Universe::from_repo(root).map_err(|e| e.to_string())?;
        prune_debt(&u5, None)?;
        let u6 = Universe::from_repo(root).map_err(|e| e.to_string())?;
        baselines = read_baselines(&u6)?;
    }
    Ok(baselines)
}

fn sync_rule_files(repo: &Universe, git_ref: &str, base: &Universe) -> Result<(), String> {
    let mut writes = BTreeMap::new();
    let mut deletes = Vec::new();
    for rel in changed_under(repo, git_ref, &[POLICY])? {
        let dst = base.root.join(&rel);
        if has_file(&repo.root, &rel) {
            let bytes = load_bytes(&repo.root, &rel)?;
            writes.insert(dst, bytes);
        } else if has_file(&base.root, &rel) {
            deletes.push(dst);
        }
    }
    for (path, data) in writes {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::write(path, data).map_err(|e| e.to_string())?;
    }
    for path in deletes {
        if path.exists() {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn apply_renames(base: &Universe, moved: &BTreeMap<String, String>) -> Result<(), String> {
    let mut writes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    for (old, new) in moved {
        if !has_file(&base.root, old) {
            continue;
        }
        writes.insert(base.root.join(new), load_bytes(&base.root, old)?);
        deletes.push(base.root.join(old));
    }
    if writes.is_empty() {
        return Ok(());
    }
    for (target, data) in &writes {
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::write(target, data).map_err(|e| e.to_string())?;
    }
    for old_path in deletes {
        if !writes.contains_key(&old_path) && old_path.exists() {
            fs::remove_file(&old_path).map_err(|e| e.to_string())?;
        }
    }
    stage_all(base)?;
    Ok(())
}

fn apply_deletions(
    repo: &Universe,
    git_ref: &str,
    base: &Universe,
    moved: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut deleted = false;
    for rel in changed_under(repo, git_ref, &[])? {
        if !moved.contains_key(&rel)
            && rel.rsplit('/').next() != Some(MANIFEST)
            && !has_file(&repo.root, &rel)
            && has_file(&base.root, &rel)
        {
            fs::remove_file(base.root.join(&rel)).map_err(|e| e.to_string())?;
            deleted = true;
        }
    }
    if deleted {
        stage_all(base)?;
    }
    Ok(())
}

fn apply_declarations(repo: &Universe, base: &Universe) -> Result<(), String> {
    let staged = Universe::from_repo(&base.root).map_err(|e| e.to_string())?;
    let head_paths: BTreeSet<String> = repo
        .files_sorted
        .iter()
        .filter(|p| p.rsplit('/').next() == Some(MANIFEST))
        .cloned()
        .collect();
    let base_paths: BTreeSet<String> = staged
        .files_sorted
        .iter()
        .filter(|p| p.rsplit('/').next() == Some(MANIFEST))
        .cloned()
        .collect();
    let empty_debt = DebtTable::new();
    let mut wanted: BTreeMap<&str, String> = head_paths
        .iter()
        .map(|path| {
            (
                path.as_str(),
                set_debt(&repo.load_text(path).unwrap_or_default(), &empty_debt),
            )
        })
        .collect();
    let replay_tops: FxHashSet<&str> = staged
        .files_sorted
        .iter()
        .map(String::as_str)
        .filter(|p| !base_paths.contains(*p))
        .chain(wanted.iter().filter_map(|(&path, text)| {
            (!text.is_empty() || base_paths.contains(path)).then_some(path)
        }))
        .filter_map(|p| p.split_once('/').map(|(top, _)| top))
        .collect();
    // Declarations for directories holding only new content have no site in this replay.
    let missing_roles: BTreeMap<String, BTreeSet<String>> = read_roles(repo)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(role, dirs)| {
            let absent: BTreeSet<String> = dirs
                .into_iter()
                .filter(|dir| repo.dirs.contains(dir) && !replay_tops.contains(dir.as_str()))
                .collect();
            (!absent.is_empty()).then_some((role, absent))
        })
        .collect();
    if !missing_roles.is_empty()
        && let Some(text) = wanted.get_mut(MANIFEST)
    {
        *text = mt_remove_entries(
            text,
            &BTreeMap::from([("roles".to_string(), missing_roles)]),
        )?;
    }
    let mut writes = BTreeMap::new();
    for (path, text) in wanted {
        let cur = if staged.files.contains(path) {
            staged.load_text(path).unwrap_or_default()
        } else {
            String::new()
        };
        if cur != text {
            writes.insert(base.root.join(path), text);
        }
    }
    let deletes: Vec<PathBuf> = base_paths
        .difference(&head_paths)
        .map(|p| base.root.join(p))
        .collect();
    if !writes.is_empty() || !deletes.is_empty() {
        base.apply_writes(&writes, &deletes)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn apply_content(
    repo: &Universe,
    git_ref: &str,
    checkout: &Universe,
    moved: &BTreeMap<String, String>,
) -> Result<(), String> {
    let device: FxHashSet<String> = changed_under(repo, git_ref, &[POLICY])?
        .into_iter()
        .collect();
    let back: BTreeMap<&str, &str> = moved
        .iter()
        .map(|(old, new)| (new.as_str(), old.as_str()))
        .collect();
    let named: FxHashSet<String> = read_roles(checkout)
        .unwrap_or_default()
        .into_values()
        .flatten()
        .collect();
    let mut writes: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    for rel in changed_under(repo, git_ref, &[])? {
        if device.contains(&rel) || rel.rsplit('/').next() == Some(MANIFEST) {
            continue;
        }
        let target = back.get(rel.as_str()).copied().unwrap_or(rel.as_str());
        if has_file(&repo.root, &rel) {
            // The ref's roles cannot measure a package first declared by the change.
            if !named.is_empty()
                && let Some((top, _)) = target.split_once('/')
                && !named.contains(top)
            {
                continue;
            }
            writes.insert(checkout.root.join(target), load_bytes(&repo.root, &rel)?);
        } else if has_file(&checkout.root, target) {
            deletes.push(checkout.root.join(target));
        }
    }
    let head_tops: FxHashSet<&str> = if deletes.is_empty() {
        FxHashSet::default()
    } else {
        repo.files_sorted
            .iter()
            .map(|p| first_component(p))
            .collect()
    };
    let kept_deletes: Vec<PathBuf> = deletes
        .into_iter()
        .filter(|path| {
            if writes.contains_key(path) {
                return false;
            }
            let rel = path.strip_prefix(&checkout.root).unwrap_or(path);
            let top = rel
                .components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .unwrap_or_default();
            !named.contains(&top) || head_tops.contains(top.as_str())
        })
        .collect();
    if writes.is_empty() && kept_deletes.is_empty() {
        return Ok(());
    }
    for (path, data) in writes {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::write(path, data).map_err(|e| e.to_string())?;
    }
    for path in kept_deletes {
        if path.exists() {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    stage_all(checkout)?;
    Ok(())
}

struct ImportFromFinder<'a> {
    old_module: &'a str,
    symbol_name: &'a str,
    line_index: &'a LineIndex,
    lines: BTreeSet<usize>,
}

impl<'a> Visitor<'a> for ImportFromFinder<'a> {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        if let ast::Stmt::ImportFrom(imp) = stmt
            && imp.level == 0
            && imp.module.as_deref() == Some(self.old_module)
            && imp
                .names
                .iter()
                .any(|a| a.name.as_str() == self.symbol_name)
        {
            self.lines
                .insert(self.line_index.line_index(imp.range.start()).get());
        }
        walk_stmt(self, stmt);
    }
}

type RetargetResult = (String, Vec<(usize, String, String)>);

fn retarget_imports(path: &str, source: &str, mv: &SymbolMove) -> Result<RetargetResult, String> {
    let parsed = parse_module(source).map_err(|e| format!("{path}: cannot parse: {}", e.error))?;
    let old_module = mv
        .old
        .strip_suffix(".py")
        .unwrap_or(&mv.old)
        .replace('/', ".");
    let new_module = mv
        .new
        .strip_suffix(".py")
        .unwrap_or(&mv.new)
        .replace('/', ".");
    let li = LineIndex::from_source_text(source);
    let mut finder = ImportFromFinder {
        old_module: &old_module,
        symbol_name: &mv.name,
        line_index: &li,
        lines: BTreeSet::new(),
    };
    for stmt in parsed.suite() {
        finder.visit_stmt(stmt);
    }
    if finder.lines.is_empty() {
        return Ok((source.to_string(), Vec::new()));
    }
    let pattern = format!(r"^(\s*from\s+){}(\s+import\b)", regex::escape(&old_module));
    let re = Regex::new(&pattern).unwrap();
    let mut text_lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut rewrites = Vec::new();
    for number in finder.lines {
        if number == 0 || number > text_lines.len() {
            continue;
        }
        let line = &text_lines[number - 1];
        let replacement = format!("${{1}}{new_module}${{2}}");
        let updated = re.replace(line, replacement.as_str()).into_owned();
        if updated != *line {
            text_lines[number - 1] = updated;
            rewrites.push((number, old_module.clone(), new_module.clone()));
        }
    }
    Ok((text_lines.concat(), rewrites))
}

fn apply_symbol_moves(
    repo: &Universe,
    git_ref: &str,
    base: &Universe,
    moves: &[SymbolMove],
) -> Result<(Vec<String>, Vec<String>), String> {
    if moves.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mut rewritten = Vec::new();
    let mut ignored = Vec::new();
    let base_u = Universe::from_repo(&base.root).map_err(|e| e.to_string())?;
    for mv in moves {
        let touched: BTreeSet<String> = changed_under(repo, git_ref, &[&mv.old, &mv.new])?
            .into_iter()
            .collect();
        let applies = touched.contains(&mv.old)
            && touched.contains(&mv.new)
            && has_file(&repo.root, &mv.new)
            && defines_symbol(&mv.new, &load_bytes(&repo.root, &mv.new)?, &mv.name)?
            && !(has_file(&repo.root, &mv.old)
                && defines_symbol(&mv.old, &load_bytes(&repo.root, &mv.old)?, &mv.name)?);
        if !applies {
            ignored.push(format!(
                "meizel: warning: `Symbol-Move: {}::{} -> {}` does not describe this change (the name stays in its old file, the new file does not define it, or the diff does not touch both); ignored",
                mv.old, mv.name, mv.new
            ));
            continue;
        }
        let mut lines = Vec::new();
        for rel in &base_u.files_sorted {
            if !rel.ends_with(".py") {
                continue;
            }
            let Ok(text) = base_u.load_text(rel) else {
                continue;
            };
            if !text.contains(&mv.name) {
                continue;
            }
            let (updated, rewrites) = retarget_imports(rel, &text, mv)?;
            if rewrites.is_empty() {
                continue;
            }
            base_u
                .write_text(rel, &updated)
                .map_err(|e| e.to_string())?;
            for (number, old_mod, new_mod) in rewrites {
                lines.push(format!(
                    "base import rewritten: {rel}:{number} {old_mod}.{} -> {new_mod}.{} (Symbol-Move, declared in the pull request body)",
                    mv.name, mv.name
                ));
            }
        }
        if lines.is_empty() {
            ignored.push(format!(
                "meizel: warning: `Symbol-Move: {}::{} -> {}` matches no import the base points at the old home; nothing to retarget",
                mv.old, mv.name, mv.new
            ));
        }
        rewritten.extend(lines);
    }
    if !rewritten.is_empty() {
        stage_all(base)?;
    }
    Ok((rewritten, ignored))
}

fn baseline_totals(baselines: &Baselines) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for table in baselines.values() {
        for (&code, rows) in table {
            let sum: usize = rows.values().map(|e| e.count).sum();
            *counts.entry(code.as_str().to_string()).or_insert(0) += sum;
        }
    }
    counts
}

fn compute_excess(
    tree: &Recorded,
    found: &Baselines,
) -> Vec<(String, String, String, usize, usize)> {
    let mut out = Vec::new();
    for (owner, table) in tree {
        let known = found.get(owner);
        for (code, rows) in table {
            for (key, &have) in rows {
                let want = known
                    .and_then(|t| {
                        t.iter()
                            .find(|(c, _)| c.as_str() == code)
                            .and_then(|(_, r)| r.get(key))
                    })
                    .map_or(0, |e| e.count);
                if have > want {
                    let where_ = if owner.is_empty() {
                        ".".to_string()
                    } else {
                        owner.clone()
                    };
                    out.push((where_, code.clone(), key.clone(), have, want));
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn run_diff(
    universe: &Universe,
    base_dir: &Path,
    git_ref: &str,
    on_growth: &str,
    by_target: bool,
    target_prefix: &[String],
    depth: usize,
    symbol_moves_file: Option<&str>,
    waive_if_changed: &[String],
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    if on_growth != "fail" && on_growth != "warn" {
        return Err(format!(
            "invalid --on-growth value {}: expected 'fail' or 'warn'",
            py_repr(on_growth)
        ));
    }
    let symbols = match symbol_moves_file {
        Some(p) if !p.is_empty() => {
            let path = if Path::new(p).is_absolute() {
                PathBuf::from(p)
            } else {
                let candidate = base_dir.join(p);
                if candidate.exists() {
                    candidate
                } else {
                    universe.root.join(p)
                }
            };
            let text = fs::read_to_string(&path).map_err(|e| format!("{p}: cannot read: {e}"))?;
            parse_symbol_move_lines(&text)
        }
        _ => Vec::new(),
    };
    let base_texts = manifest_texts_at(universe, git_ref)?;
    let changed_decls = declarations_changed(universe, &base_texts);
    let extra_changed = if waive_if_changed.is_empty() {
        false
    } else {
        let specs: Vec<&str> = waive_if_changed.iter().map(String::as_str).collect();
        !changed_under(universe, git_ref, &specs)?.is_empty()
    };
    let policy_changed = !changed_under(universe, git_ref, &[POLICY])?.is_empty();
    let rules_changed =
        !changed_decls.is_empty() || extra_changed || policy_changed || !symbols.is_empty();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let grew;

    if rules_changed {
        let base_totals = totals_from_texts(&base_texts);
        let moved = renames_since(universe, git_ref)?;
        let under_change = {
            let wt = universe
                .checkout_worktree(git_ref)
                .map_err(|e| e.to_string())?;
            prepare_policy_snapshot(&wt.universe)?;
            let fresh = Universe::from_repo(&wt.universe.root).map_err(|e| e.to_string())?;
            refuse_unreadable(&manifest_diagnostics(&fresh)?, git_ref)?;
            apply_renames(&fresh, &moved)?;
            apply_deletions(universe, git_ref, &fresh, &moved)?;
            sync_rule_files(universe, git_ref, &fresh)?;
            apply_declarations(universe, &fresh)?;
            let fresh2 = Universe::from_repo(&wt.universe.root).map_err(|e| e.to_string())?;
            regenerate_role_regions(&fresh2)?;
            stage_all(&fresh2)?;
            let (rewritten, ignored) = apply_symbol_moves(universe, git_ref, &fresh2, &symbols)?;
            let found = regenerated_baselines(&wt.universe.root, git_ref)?;
            (found, rewritten, ignored)
        };
        let under_reference = {
            let wt = universe
                .checkout_worktree(git_ref)
                .map_err(|e| e.to_string())?;
            prepare_policy_snapshot(&wt.universe)?;
            apply_content(universe, git_ref, &wt.universe, &moved)?;
            let fresh = Universe::from_repo(&wt.universe.root).map_err(|e| e.to_string())?;
            regenerate_role_regions(&fresh)?;
            stage_all(&fresh)?;
            regenerated_baselines(&wt.universe.root, git_ref)?
        };
        let tree = recorded_when_merged(universe, git_ref, &base_texts)?;
        let found_totals = baseline_totals(&under_change.0);
        let tree_totals = recorded_totals(&tree);
        let ref_totals = baseline_totals(&under_reference);
        let all_codes: BTreeSet<&String> = base_totals
            .keys()
            .chain(found_totals.keys())
            .chain(tree_totals.keys())
            .collect();
        let ref_short: String = git_ref.chars().take(12).collect();
        stdout.push(format!(
            "{:<20}{ref_short:>14}{:>11}{:>8}{:>8}{:>9}{:>8}",
            "code", "new rules", "tree", "rules", "content", "repaid"
        ));
        for code in all_codes {
            let b = base_totals.get(code).copied().unwrap_or(0) as isize;
            let f = found_totals.get(code).copied().unwrap_or(0) as isize;
            let t = tree_totals.get(code).copied().unwrap_or(0) as isize;
            let r = ref_totals.get(code).copied().unwrap_or(0) as isize;
            stdout.push(format!(
                "{code:<20}{b:>14}{f:>11}{t:>8}{:>+8}{:>+9}{:>+8}",
                f - b,
                t - f,
                b - r
            ));
        }
        let b_sum: isize = base_totals.values().copied().sum::<usize>() as isize;
        let f_sum: isize = found_totals.values().copied().sum::<usize>() as isize;
        let t_sum: isize = tree_totals.values().copied().sum::<usize>() as isize;
        let r_sum: isize = ref_totals.values().copied().sum::<usize>() as isize;
        let rules_delta = f_sum - b_sum;
        let content_delta = t_sum - f_sum;
        let repaid_delta = b_sum - r_sum;
        stdout.push(format!(
            "{:<20}{b_sum:>14}{f_sum:>11}{t_sum:>8}{rules_delta:>+8}{content_delta:>+9}{repaid_delta:>+8}",
            "total"
        ));
        stdout.push(format!(
            "meizel: rules {rules_delta:+} / content {content_delta:+} / repaid {repaid_delta:+} against {ref_short}"
        ));
        stdout.extend(under_change.1);
        stdout.push("meizel: what this change edits in the measurement:".to_string());
        for line in measurement_lines(universe, git_ref, waive_if_changed, &changed_decls)? {
            stdout.push(format!("  {line}"));
        }
        let excess = compute_excess(&tree, &under_change.0);
        stdout.extend(under_change.2);
        if excess.is_empty() {
            stdout.push(format!(
                "meizel: no content growth against {git_ref}: the rules account for the rest"
            ));
            grew = false;
        } else {
            let shown = excess.len().min(DEBT_ROWS);
            let more = excess.len() - shown;
            stdout.push(format!(
                "meizel: the change records debt the rules do not find in {ref_short}'s content:"
            ));
            for (where_, code, key, have, want) in excess.into_iter().take(DEBT_ROWS) {
                stdout.push(format!(
                    "  {where_}: {key} ({code}) {have} recorded, {want} found"
                ));
            }
            if more > 0 {
                stdout.push(format!("  ... and {more} more"));
            }
            stdout.push(
                "meizel: a rule change records only what the rules find in the unchanged code; move files and change code in their own change".to_string(),
            );
            grew = true;
        }
    } else {
        let (lines, did_grow) = totals_diff(universe, git_ref, &base_texts)?;
        stdout.extend(lines);
        stdout.push(format!(
            "meizel: totals only: this change edits no rule code, policy or declaration, so it has no rules/content split against {git_ref}"
        ));
        grew = did_grow;
    }

    if by_target {
        stdout.push(String::new());
        stdout.extend(by_target_lines(
            universe,
            git_ref,
            &base_texts,
            target_prefix,
            depth,
        )?);
        stdout.push(String::new());
    }

    if !grew {
        if !rules_changed {
            stdout.push(format!("meizel: no growth against {git_ref}"));
        }
        return Ok((0, stdout, stderr));
    }
    let warning = if on_growth == "fail" { "" } else { " warning:" };
    stderr.push(format!(
        "meizel:{warning} recorded debt grew against {git_ref}. {GROWTH_GUIDE}"
    ));
    Ok((if on_growth == "fail" { 1 } else { 0 }, stdout, stderr))
}
