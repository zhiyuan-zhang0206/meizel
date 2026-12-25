use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;

use crate::debt::{self, DebtEntry, DebtTable};
use crate::engine::{self, Analysis};
use crate::graph::{cycle_through, reachable, strongly_connected, unneeded_back_edges};
use crate::manifest::{Manifest, is_manifest_test_path, manifest_path};
use crate::model::{
    Code, DOOR_FILES, Diagnostic, Fact, Language, SOURCE_EXTENSIONS, first_component,
    is_private_module, py_repr, within,
};
use crate::rule::{self, Projection, is_private_name};
use crate::universe::{MANIFEST, Universe};

static HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[([\w.-]+)\]\s*(?:#.*)?$").expect("valid header regex"));
static ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\s*)("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*\["#).expect("valid entry regex")
});
static QUOTED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'"#).expect("valid quoted regex"));
static EXTERNAL_ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*("[^"]*"|'[^']*'|[\w.-]+)\s*=\s*["']"#).expect("valid external entry regex")
});
static KEYED_ENTRY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*("[^"]*"|'[^']*'|[\w.-]+)\s*="#).expect("valid keyed entry regex")
});
static EXPORTS_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^exports\s*=\s*\[").expect("valid exports regex"));
static DEBT_SECTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[\s*debt\b").expect("valid debt section regex"));
static DEBT_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[\s*debt\s*(?:\.[^\]]*)?\]\s*(?:#.*)?$").expect("valid debt header regex")
});
static ANY_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[[^\]]*\]\s*(?:#.*)?$").expect("valid any header regex"));
static DEBT_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\[\s*debt\s*\.\s*([^\]]*?)\s*\]").expect("valid debt code regex")
});
static DEBT_ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*("(?:[^"\\]|\\.)*")\s*="#).expect("valid debt row regex"));
static COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*#").expect("valid comment regex"));

type SectionRemovals = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;
type Removals = BTreeMap<String, SectionRemovals>;
type Edges<'a> = BTreeMap<(String, String), Vec<&'a Fact>>;

fn split_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    text.lines().map(str::to_string).collect()
}

fn unquote(key: &str) -> &str {
    if key.len() >= 2 && (key.starts_with('"') || key.starts_with('\'')) {
        &key[1..key.len() - 1]
    } else {
        key
    }
}

fn entry_end(lines: &[String], start: usize) -> usize {
    let mut depth: isize = 0;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let stripped = QUOTED_RE.replace_all(line, "");
        let code = stripped.split('#').next().unwrap_or("");
        for ch in code.bytes() {
            if ch == b'[' {
                depth += 1;
            } else if ch == b']' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            return index;
        }
    }
    lines.len().saturating_sub(1)
}

fn items(block: &str) -> Vec<String> {
    let (Some(open), Some(close)) = (block.find('['), block.rfind(']')) else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }
    let body = &block[open + 1..close];
    let uncommented: String = body
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let mut names = Vec::new();
    for cap in QUOTED_RE.captures_iter(&uncommented) {
        if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
            names.push(m.as_str().to_string());
        }
    }
    names
}

fn format_json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
}

fn format_entry_line(prefix: &str, key: Option<&str>, values: &[String]) -> String {
    let listing = values
        .iter()
        .map(|v| format_json_string(v))
        .collect::<Vec<_>>()
        .join(", ");
    match key {
        Some(k) => format!("{prefix}{} = [{listing}]", format_json_string(k)),
        None => format!("{prefix}exports = [{listing}]"),
    }
}

fn section_bounds(lines: &[String], section: &str) -> Option<(usize, usize)> {
    for (index, line) in lines.iter().enumerate() {
        if let Some(cap) = HEADER_RE.captures(line)
            && cap.get(1).is_some_and(|m| m.as_str() == section)
        {
            let end = lines
                .iter()
                .enumerate()
                .skip(index + 1)
                .find(|(_, l)| HEADER_RE.is_match(l))
                .map_or(lines.len(), |(i, _)| i);
            return Some((index + 1, end));
        }
    }
    None
}

fn section_entries(lines: &[String], start: usize, end: usize) -> Vec<(String, usize, usize)> {
    let mut found = Vec::new();
    let mut index = start;
    while index < end {
        if let Some(cap) = ENTRY_RE.captures(&lines[index]) {
            let last = entry_end(lines, index);
            let key = unquote(cap.get(2).map_or("", |m| m.as_str())).to_string();
            found.push((key, index, last));
            index = last + 1;
        } else {
            index += 1;
        }
    }
    found
}

fn append_table(lines: &[String], block: &[String]) -> String {
    let debt = lines
        .iter()
        .position(|line| DEBT_SECTION_RE.is_match(line))
        .unwrap_or(lines.len());
    let mut before: Vec<&str> = lines[..debt].iter().map(String::as_str).collect();
    while before.last().is_some_and(|l| l.trim().is_empty()) {
        before.pop();
    }
    let after: Vec<&str> = lines[debt..].iter().map(String::as_str).collect();
    let mut out: Vec<&str> = Vec::new();
    out.extend(&before);
    if !before.is_empty() {
        out.push("");
    }
    for line in block {
        out.push(line.as_str());
    }
    if !after.is_empty() {
        out.push("");
        out.extend(&after);
    }
    format!("{}\n", out.join("\n"))
}

fn add_uses(text: &str, additions: &BTreeMap<String, BTreeSet<String>>) -> String {
    let mut lines = split_lines(text);
    if section_bounds(&lines, "uses").is_none() {
        let mut block = Vec::with_capacity(additions.len() + 1);
        block.push("[uses]".to_string());
        for (key, vals) in additions {
            let sorted: Vec<String> = vals.iter().cloned().collect();
            block.push(format_entry_line("", Some(key), &sorted));
        }
        return append_table(&lines, &block);
    }

    let mut pending = additions.clone();
    if let Some((start, end)) = section_bounds(&lines, "uses") {
        let entries = section_entries(&lines, start, end);
        for (key, first, last) in entries.into_iter().rev() {
            if let Some(add_vals) = pending.remove(&key) {
                let block = lines[first..=last].join("\n");
                let mut merged: BTreeSet<String> = items(&block).into_iter().collect();
                merged.extend(add_vals);
                let sorted: Vec<String> = merged.into_iter().collect();
                let indent = ENTRY_RE
                    .captures(&lines[first])
                    .and_then(|c| c.get(1))
                    .map_or("", |m| m.as_str())
                    .to_string();
                let replacement = format_entry_line(&indent, Some(&key), &sorted);
                lines.splice(first..=last, [replacement]);
            }
        }
    }

    for (key, vals) in pending {
        let (start, end) = section_bounds(&lines, "uses").unwrap_or((lines.len(), lines.len()));
        let entries = section_entries(&lines, start, end);
        let position = entries
            .iter()
            .find(|(k, _, _)| k.as_str() > key.as_str())
            .map_or_else(
                || entries.last().map_or(start, |(_, _, last)| last + 1),
                |(_, first, _)| *first,
            );
        let sorted: Vec<String> = vals.into_iter().collect();
        lines.insert(position, format_entry_line("", Some(&key), &sorted));
    }
    format!("{}\n", lines.join("\n"))
}

fn add_exports(text: &str, names: &BTreeSet<String>) -> String {
    let mut lines = split_lines(text);
    let top = lines
        .iter()
        .position(|l| HEADER_RE.is_match(l))
        .unwrap_or(lines.len());
    for index in 0..top {
        if EXPORTS_LINE_RE.is_match(&lines[index]) {
            let last = entry_end(&lines, index);
            let block = lines[index..=last].join("\n");
            let mut merged: BTreeSet<String> = items(&block).into_iter().collect();
            merged.extend(names.iter().cloned());
            let sorted: Vec<String> = merged.into_iter().collect();
            lines.splice(index..=last, [format_entry_line("", None, &sorted)]);
            return format!("{}\n", lines.join("\n"));
        }
    }
    let sorted: Vec<String> = names.iter().cloned().collect();
    let row = format_entry_line("", None, &sorted);
    if lines.is_empty() {
        format!("{row}\n")
    } else {
        let mut out = vec![row, String::new()];
        out.extend(lines);
        format!("{}\n", out.join("\n"))
    }
}

fn rewrite_entry(
    lines: &[String],
    start: usize,
    end: usize,
    drop: &BTreeSet<String>,
) -> Result<Vec<String>, String> {
    let Some(cap) = ENTRY_RE.captures(&lines[start]) else {
        return Err(format!(
            "line {}: not a manifest entry: {}",
            start + 1,
            py_repr(&lines[start])
        ));
    };
    let indent = cap.get(1).map_or("", |m| m.as_str());
    let key_raw = cap.get(2).map_or("", |m| m.as_str());
    let block = lines[start..=end].join("\n");
    let kept: Vec<String> = items(&block)
        .into_iter()
        .filter(|item| !drop.contains(item))
        .collect();
    if kept.is_empty() || drop.contains("*") {
        return Ok(Vec::new());
    }
    let values = kept
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(vec![format!("{indent}{key_raw} = [{values}]")])
}

fn keyed_line_key(section: &str, line: &str) -> Option<String> {
    let cap = match section {
        "state" | "roots" | "purity" => KEYED_ENTRY_RE.captures(line)?,
        "external" | "dynamic-attrs" => EXTERNAL_ENTRY_RE.captures(line)?,
        _ => return None,
    };
    Some(unquote(cap.get(1)?.as_str()).to_string())
}

fn drop_empty_sections(lines: Vec<String>) -> String {
    let mut kept: Vec<String> = Vec::new();
    for (position, line) in lines.iter().enumerate() {
        if HEADER_RE.is_match(line) {
            let following = lines[position + 1..]
                .iter()
                .find(|x| !x.trim().is_empty() && !x.trim_start().starts_with('#'))
                .map_or("", String::as_str);
            if following.is_empty() || HEADER_RE.is_match(following) {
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
        .any(|x| !x.trim().is_empty() && !x.trim_start().starts_with('#'))
    {
        format!("{}\n", kept.join("\n"))
    } else {
        String::new()
    }
}

fn remove_entries(text: &str, removals: &SectionRemovals) -> Result<String, String> {
    let lines = split_lines(text);
    let mut out: Vec<String> = Vec::new();
    let mut section = String::new();
    let mut index = 0usize;
    while index < lines.len() {
        if let Some(cap) = HEADER_RE.captures(&lines[index]) {
            section = cap.get(1).map_or("", |m| m.as_str()).to_string();
        }
        if let Some(key) = keyed_line_key(&section, &lines[index])
            && removals
                .get(&section)
                .is_some_and(|tbl| tbl.contains_key(&key))
        {
            index += 1;
            continue;
        }
        if let Some(cap) = ENTRY_RE.captures(&lines[index])
            && let Some(tbl) = removals.get(&section)
        {
            let end = entry_end(&lines, index);
            let key = unquote(cap.get(2).map_or("", |m| m.as_str()));
            if let Some(drop) = tbl.get(key) {
                out.extend(rewrite_entry(&lines, index, end, drop)?);
            } else {
                out.extend_from_slice(&lines[index..=end]);
            }
            index = end + 1;
            continue;
        }
        out.push(lines[index].clone());
        index += 1;
    }
    Ok(drop_empty_sections(out))
}

fn is_source_ext(name: &str) -> bool {
    SOURCE_EXTENSIONS.iter().any(|ext| name.ends_with(ext))
}

fn collect_dangling(
    universe: &Universe,
    directory: &str,
    text: &str,
) -> Vec<(String, Option<String>, Option<String>)> {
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
    let has_child =
        |name: &str, deep: bool| -> bool { children.contains(name) || (deep && is_tracked(name)) };
    let unique_names = |val: &toml::Value| -> Option<Vec<String>> {
        let arr = val.as_array()?;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for item in arr {
            let s = item.as_str()?;
            if seen.insert(s.to_string()) {
                out.push(s.to_string());
            }
        }
        Some(out)
    };

    let mut dangling = Vec::new();
    if let Some(exp_val) = root_tbl.get("exports")
        && let Some(names) = unique_names(exp_val)
    {
        for name in names {
            if !is_private_module(&name) && !has_child(&name, false) {
                dangling.push(("exports".to_string(), None, Some(name)));
            }
        }
    }
    if let Some(uses_tbl) = root_tbl.get("uses").and_then(toml::Value::as_table) {
        for (key, val) in uses_tbl {
            if !has_child(key, true) {
                dangling.push(("uses".to_string(), Some(key.clone()), None));
                continue;
            }
            if let Some(targets) = unique_names(val) {
                for target in targets {
                    if first_component(&target) != first_component(key) && !has_child(&target, true)
                    {
                        dangling.push(("uses".to_string(), Some(key.clone()), Some(target)));
                    }
                }
            }
        }
    }
    if let Some(loads_tbl) = root_tbl.get("loads").and_then(toml::Value::as_table) {
        for (key, val) in loads_tbl {
            if !has_child(key, false) {
                dangling.push(("loads".to_string(), Some(key.clone()), None));
                continue;
            }
            if let Some(targets) = unique_names(val) {
                for target in targets {
                    if !universe.dirs.contains(&target) {
                        dangling.push(("loads".to_string(), Some(key.clone()), Some(target)));
                    }
                }
            }
        }
    }
    for section in ["external", "dynamic-attrs"] {
        if let Some(tbl) = root_tbl.get(section).and_then(toml::Value::as_table) {
            for key in tbl.keys() {
                if is_source_ext(key) && !has_child(key, false) {
                    dangling.push((section.to_string(), Some(key.clone()), None));
                }
            }
        }
    }
    if let Some(tbl) = root_tbl.get("purity").and_then(toml::Value::as_table) {
        for (key, raw) in tbl {
            let valid_level = match raw.as_str() {
                Some("strict" | "ratchet") => true,
                _ => raw.as_table().is_some_and(|ft| {
                    ft.len() == 2
                        && ft.get("mode").and_then(toml::Value::as_str) == Some("off")
                        && ft
                            .get("why")
                            .and_then(toml::Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty())
                }),
            };
            if valid_level && key != "." && !has_child(key, false) {
                dangling.push(("purity".to_string(), Some(key.clone()), None));
            }
        }
    }
    for section in ["state", "roots"] {
        if let Some(tbl) = root_tbl.get(section).and_then(toml::Value::as_table) {
            for key in tbl.keys() {
                if is_source_ext(key) && !key.contains('/') && !has_child(key, false) {
                    dangling.push((section.to_string(), Some(key.clone()), None));
                }
            }
        }
    }
    dangling
}

fn collect_removals(universe: &Universe, analysis: &Analysis) -> (Removals, Vec<String>) {
    let mut removals: Removals = Removals::new();
    let mut changes: Vec<String> = Vec::new();

    let (loaders, _, _) = rule::declared_sites(&analysis.manifests);
    let stale_edges = rule::stale_edges(&analysis.manifests, &analysis.needed);
    let stale_loads = rule::stale_sites(&analysis.scans, &loaders, None);
    let (_, stale_exports) = rule::stale_exports(&analysis.manifests, &analysis.projections);

    for (directory, cf, ct) in stale_edges {
        removals
            .entry(directory.clone())
            .or_default()
            .entry("uses".to_string())
            .or_default()
            .entry(cf.clone())
            .or_default()
            .insert(ct.clone());
        changes.push(format!(
            "{}: removed {cf} -> {ct}",
            manifest_path(&directory)
        ));
    }
    for (directory, name) in stale_loads {
        let mut set = BTreeSet::new();
        set.insert("*".to_string());
        removals
            .entry(directory.clone())
            .or_default()
            .entry("loads".to_string())
            .or_default()
            .insert(name.clone(), set);
        changes.push(format!(
            "{}: removed [loads] {name}",
            manifest_path(&directory)
        ));
    }
    for (directory, child) in stale_exports {
        removals
            .entry(directory.clone())
            .or_default()
            .entry(String::new())
            .or_default()
            .entry("exports".to_string())
            .or_default()
            .insert(child.clone());
        changes.push(format!(
            "{}: removed [exports] {child}",
            manifest_path(&directory)
        ));
    }
    for directory in analysis.manifests.keys() {
        let mpath = manifest_path(directory);
        let Ok(text) = universe.load_text(&mpath) else {
            continue;
        };
        for (section, key, target) in collect_dangling(universe, directory, &text) {
            let sec_key = if section == "exports" {
                String::new()
            } else {
                section.clone()
            };
            let entry_key = key.clone().unwrap_or_else(|| "exports".to_string());
            let target_val = target.clone().unwrap_or_else(|| "*".to_string());
            removals
                .entry(directory.clone())
                .or_default()
                .entry(sec_key)
                .or_default()
                .entry(entry_key)
                .or_default()
                .insert(target_val);
            let arrow = if key.is_some() && target.is_some() {
                " -> "
            } else {
                ""
            };
            changes.push(format!(
                "{}: removed [{section}] {}{arrow}{} (not a child any more)",
                mpath,
                key.as_deref().unwrap_or(""),
                target.as_deref().unwrap_or("")
            ));
        }
    }
    (removals, changes)
}

fn apply_removals(universe: &Universe, removals: &Removals) -> Result<(), String> {
    let mut writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut deletes: Vec<PathBuf> = Vec::new();
    for (directory, sections) in removals {
        let rel = manifest_path(directory);
        let before = universe
            .load_text(&rel)
            .map_err(|e| format!("{rel}: cannot read: {e}"))?;
        let updated = remove_entries(&before, sections)?;
        if updated == before {
            return Err(format!(
                "{rel}: cannot remove {sections:?}; edit it by hand"
            ));
        }
        let full = universe.root.join(&rel);
        if updated.is_empty() {
            deletes.push(full);
        } else {
            writes.insert(full, updated);
        }
    }
    universe
        .apply_writes(&writes, &deletes)
        .map_err(|e| format!("failed to write manifests: {e}"))
}

fn prune_manifests(universe: &Universe) -> Result<(Vec<String>, Universe, Analysis), String> {
    let mut changes = Vec::new();
    let mut cur_universe = Universe::from_repo(&universe.root).map_err(|e| e.to_string())?;
    loop {
        let analysis = engine::analyze(&cur_universe, None)?;
        let (removals, found) = collect_removals(&cur_universe, &analysis);
        if removals.is_empty() {
            return Ok((changes, cur_universe, analysis));
        }
        changes.extend(found);
        apply_removals(&cur_universe, &removals)?;
        cur_universe = Universe::from_repo(&universe.root).map_err(|e| e.to_string())?;
    }
}

fn render_debt_entry(entry: &DebtEntry) -> String {
    if entry.owner.is_empty() && entry.until.is_empty() {
        return entry.count.to_string();
    }
    let mut fields = vec![format!("count = {}", entry.count)];
    if !entry.owner.is_empty() {
        fields.push(format!("owner = {}", format_json_string(&entry.owner)));
    }
    if !entry.until.is_empty() {
        fields.push(format!("until = {}", format_json_string(&entry.until)));
    }
    format!("{{ {} }}", fields.join(", "))
}

fn render_debt_row(key: &str, entry: &DebtEntry) -> String {
    format!("{} = {}", format_json_string(key), render_debt_entry(entry))
}

fn render_debt(table: &DebtTable) -> String {
    let mut blocks = Vec::new();
    for (code, rows) in table {
        if rows.is_empty() {
            continue;
        }
        let mut lines = Vec::with_capacity(rows.len() + 1);
        lines.push(format!("[debt.{}]", code.as_str()));
        for (key, entry) in rows {
            lines.push(render_debt_row(key, entry));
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

fn table_block(
    name: &str,
    entries: &[(&str, &DebtEntry)],
    written: &BTreeMap<String, Vec<String>>,
    lead: &[String],
) -> Vec<String> {
    let mut kept = lead.to_vec();
    kept.push(format!("[debt.{name}]"));
    let surviving: FxHashSet<&str> = entries.iter().map(|(k, _)| *k).collect();
    for (key, entry) in entries {
        if let Some(comments) = written.get(*key) {
            kept.extend(comments.iter().cloned());
        }
        kept.push(render_debt_row(key, entry));
    }
    let mut dropped = Vec::new();
    for (key, comments) in written {
        if !surviving.contains(key.as_str()) {
            dropped.extend(comments.iter().cloned());
        }
    }
    if !dropped.is_empty() {
        kept.push(String::new());
        kept.extend(dropped);
    }
    kept
}

fn rewrite_debt_section(section: &[String], table: &DebtTable) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut above: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rows: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let mut pending: Vec<String> = Vec::new();
    let mut cur_name = String::new();

    for line in section {
        if let Some(cap) = DEBT_CODE_RE.captures(line) {
            let name = cap.get(1).map_or("", |m| m.as_str()).to_string();
            if !names.contains(&name) {
                names.push(name.clone());
            }
            above.insert(name.clone(), trim_blank_lines(&pending));
            pending.clear();
            cur_name = name;
        } else if let Some(cap) = DEBT_ROW_RE.captures(line)
            && !cur_name.is_empty()
        {
            let raw_key = cap.get(1).map_or("\"\"", |m| m.as_str());
            let key = serde_json::from_str::<String>(raw_key)
                .unwrap_or_else(|_| unquote(raw_key).to_string());
            rows.entry(cur_name.clone())
                .or_default()
                .insert(key, trim_blank_lines(&pending));
            pending.clear();
        } else if COMMENT_RE.is_match(line) || line.trim().is_empty() {
            pending.push(line.trim_end().to_string());
        }
    }
    let tail = trim_blank_lines(&pending);

    let entries_named = |name: &str| -> Option<Vec<(&str, &DebtEntry)>> {
        for (code, map) in table {
            if code.as_str() == name {
                if map.is_empty() {
                    return None;
                }
                return Some(map.iter().map(|(k, v)| (k.as_str(), v)).collect());
            }
        }
        None
    };

    let mut blocks: Vec<String> = Vec::new();
    for name in &names {
        let lead = above.get(name).map_or(&[][..], Vec::as_slice);
        let empty_rows = BTreeMap::new();
        let written_rows = rows.get(name).unwrap_or(&empty_rows);
        let block = match entries_named(name) {
            None => {
                let mut b = lead.to_vec();
                for comments in written_rows.values() {
                    b.extend(comments.iter().cloned());
                }
                b
            }
            Some(entries) => table_block(name, &entries, written_rows, lead),
        };
        if !block.is_empty() {
            blocks.push(block.join("\n"));
        }
    }

    let seen: FxHashSet<&str> = names.iter().map(String::as_str).collect();
    let mut added: Vec<&str> = table
        .keys()
        .map(|c| c.as_str())
        .filter(|n| !seen.contains(n))
        .collect();
    added.sort();
    for name in added {
        if let Some(entries) = entries_named(name) {
            let empty_rows = BTreeMap::new();
            blocks.push(table_block(name, &entries, &empty_rows, &[]).join("\n"));
        }
    }
    if !tail.is_empty() {
        blocks.push(tail.join("\n"));
    }
    if blocks.is_empty() {
        Vec::new()
    } else {
        blocks.join("\n\n").lines().map(str::to_string).collect()
    }
}

fn set_debt(text: &str, table: &DebtTable) -> String {
    let lines = split_lines(text);
    let Some(start) = lines.iter().position(|l| DEBT_HEADER_RE.is_match(l)) else {
        let debt_text = render_debt(table);
        let body = text.trim_end_matches('\n');
        if debt_text.is_empty() {
            return if body.is_empty() {
                String::new()
            } else {
                format!("{body}\n")
            };
        }
        return if body.is_empty() {
            debt_text
        } else {
            format!("{body}\n\n{debt_text}")
        };
    };
    let end = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, l)| ANY_HEADER_RE.is_match(l) && !DEBT_HEADER_RE.is_match(l))
        .map_or(lines.len(), |(i, _)| i);
    let section = rewrite_debt_section(&lines[start..end], table);
    let need_tail = !section.is_empty()
        && end < lines.len()
        && lines.get(end - 1).is_some_and(|l| l.trim().is_empty());
    let mut merged = Vec::new();
    merged.extend_from_slice(&lines[..start]);
    merged.extend(section);
    if need_tail {
        merged.push(String::new());
    }
    merged.extend_from_slice(&lines[end..]);
    while merged.last().is_some_and(|l| l.trim().is_empty()) {
        merged.pop();
    }
    if merged.is_empty() {
        String::new()
    } else {
        format!("{}\n", merged.join("\n"))
    }
}

fn prune_debt(universe: &Universe, analysis: &Analysis) -> Result<Vec<String>, String> {
    let malformed: Vec<String> = analysis
        .diagnostics
        .iter()
        .filter(|d| d.code == Code::ManifestDebt)
        .take(5)
        .map(Diagnostic::render)
        .collect();
    if !malformed.is_empty() {
        return Err(format!(
            "cannot prune while a baseline is malformed:\n{}",
            malformed.join("\n")
        ));
    }
    if !analysis.manifests.values().any(|m| !m.debt.is_empty()) {
        return Ok(Vec::new());
    }

    let mut found_counts: FxHashMap<(&str, Code, &str), usize> = FxHashMap::default();
    for d in &analysis.diagnostics {
        if let Some(ref dk) = d.debt {
            *found_counts
                .entry((dk.owner.as_str(), d.code, dk.key.as_str()))
                .or_insert(0) += 1;
        }
    }

    let mut lines = Vec::new();
    for (owner, manifest) in &analysis.manifests {
        if manifest.debt.is_empty() {
            continue;
        }
        let unneeded: FxHashSet<(String, String)> =
            unneeded_back_edges(&manifest.graph(), &manifest.back_edges())
                .into_iter()
                .collect();
        let mut table: DebtTable = DebtTable::new();
        for (&code, rows) in &manifest.debt {
            let mut kept = BTreeMap::new();
            for (key, entry) in rows {
                if code == Code::CycleEdge && unneeded.contains(&debt::local_edge(key)) {
                    continue;
                }
                let actual = found_counts
                    .get(&(owner.as_str(), code, key.as_str()))
                    .copied()
                    .unwrap_or(0);
                let lowered = entry.count.min(actual);
                if lowered > 0 {
                    kept.insert(
                        key.clone(),
                        DebtEntry {
                            count: lowered,
                            owner: entry.owner.clone(),
                            until: entry.until.clone(),
                        },
                    );
                }
            }
            if !kept.is_empty() {
                table.insert(code, kept);
            }
        }

        let rel = manifest_path(owner);
        let before = universe.load_text(&rel).unwrap_or_default();
        let after = set_debt(&before, &table);
        if after == before {
            continue;
        }
        let parsed: toml::Value = toml::from_str(&after)
            .map_err(|e| format!("{rel}: the [debt] tables cannot be rewritten: {e}"))?;
        let mut problems = Vec::new();
        let reparsed = parsed
            .as_table()
            .and_then(|t| t.get(debt::TABLE_KEY))
            .map(|v| debt::parse_debt(v, &mut |msg| problems.push(msg)))
            .unwrap_or_default();
        if !problems.is_empty() || reparsed != table {
            return Err(format!(
                "{rel}: the [debt] tables cannot be rewritten; edit by hand"
            ));
        }
        let full = universe.root.join(&rel);
        if after.trim().is_empty() {
            universe
                .apply_writes(&BTreeMap::new(), &[full])
                .map_err(|e| format!("{rel}: {e}"))?;
        } else {
            let mut writes = BTreeMap::new();
            writes.insert(full, after);
            universe
                .apply_writes(&writes, &[])
                .map_err(|e| format!("{rel}: {e}"))?;
        }
        lines.push(format!(
            "{rel}: {} recorded debts lowered to {}",
            debt::total(&manifest.debt),
            debt::total(&table)
        ));
    }
    Ok(lines)
}

fn changed_files(universe: &Universe) -> Vec<String> {
    let base = universe
        .run_git_text(&["merge-base", "HEAD", "origin/main"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "HEAD".to_string());
    let mut paths = BTreeSet::new();
    if let Ok(diff_bytes) = universe.run_git(&["diff", "--name-only", "--no-renames", "-z", &base])
    {
        for chunk in diff_bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            if let Ok(p) = std::str::from_utf8(chunk) {
                paths.insert(p.to_string());
            }
        }
    }
    if let Ok(other_bytes) = universe.run_git(&["ls-files", "--others", "--exclude-standard", "-z"])
    {
        for chunk in other_bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            if let Ok(p) = std::str::from_utf8(chunk) {
                paths.insert(p.to_string());
            }
        }
    }
    paths.into_iter().collect()
}

fn within_any(path: &str, targets: &[String]) -> bool {
    targets.iter().any(|t| t.is_empty() || within(path, t))
}

fn unfixable(proj: &Projection) -> Option<String> {
    let mut names: Vec<&str> = proj
        .fact
        .names
        .iter()
        .map(String::as_str)
        .filter(|n| is_private_name(n))
        .collect();
    names.sort();
    names.dedup();
    if !names.is_empty() {
        return Some(format!(
            "uses private name {}: use a public name",
            names.join(", ")
        ));
    }
    let last = proj.steps.len().saturating_sub(1);
    for (position, (directory, child)) in proj.steps.iter().enumerate() {
        if is_private_module(child) && !(DOOR_FILES.contains(&child.as_str()) && position == last) {
            let where_dir = if directory.is_empty() {
                "."
            } else {
                directory.as_str()
            };
            return Some(format!(
                "goes through the underscore module {} of {where_dir}: use its package door",
                py_repr(child)
            ));
        }
    }
    None
}

fn missing_exports(
    manifests: &BTreeMap<String, Manifest>,
    planned_exports: &BTreeMap<String, BTreeSet<String>>,
    proj: &Projection,
) -> Vec<(String, String)> {
    let last = proj.steps.len().saturating_sub(1);
    let mut missing = Vec::new();
    for (position, (directory, child)) in proj.steps.iter().enumerate() {
        if DOOR_FILES.contains(&child.as_str()) && position == last {
            continue;
        }
        let in_manifest = manifests
            .get(directory)
            .is_some_and(|m| m.export_set.contains(child.as_str()));
        let in_plan = planned_exports
            .get(directory)
            .is_some_and(|s| s.contains(child.as_str()));
        if !in_manifest && !in_plan {
            missing.push((directory.clone(), child.clone()));
        }
    }
    missing
}

enum EdgeAction {
    Covered,
    Declare(String, String),
    Refuse(String),
}

fn edge_action(pairs: &[(String, String)], proj: &Projection) -> EdgeAction {
    let (src, dst) = proj.relative();
    if pairs.iter().any(|(s, d)| within(src, s) && within(dst, d)) {
        return EdgeAction::Covered;
    }
    let narrowed: Vec<(&str, &str)> = pairs
        .iter()
        .filter(|(s, d)| first_component(s) == proj.cf && first_component(d) == proj.ct)
        .map(|(s, d)| (s.as_str(), d.as_str()))
        .collect();
    if narrowed.is_empty() {
        return EdgeAction::Declare(proj.cf.clone(), proj.ct.clone());
    }
    let authorised: Vec<&str> = narrowed
        .iter()
        .filter(|(s, _)| within(src, s))
        .map(|(s, _)| *s)
        .collect();
    if authorised.is_empty() {
        let listing = narrowed
            .iter()
            .map(|(s, d)| format!("{s} -> {d}"))
            .collect::<Vec<_>>()
            .join(", ");
        return EdgeAction::Refuse(format!(
            "is declared only for narrowed endpoints ({listing}) and its source is outside them: decide whether to widen the declaration"
        ));
    }
    let source = authorised
        .into_iter()
        .max_by_key(|s| s.len())
        .unwrap_or(&proj.cf);
    let depth = narrowed
        .iter()
        .filter(|(s, _)| *s == source)
        .map(|(_, d)| d.split('/').count())
        .max()
        .unwrap_or(1);
    let target = dst.split('/').take(depth).collect::<Vec<_>>().join("/");
    EdgeAction::Declare(source.to_string(), target)
}

fn cycle_problem(graph: &BTreeMap<String, Vec<String>>, proj: &Projection) -> Option<String> {
    if !reachable(graph, &proj.ct).contains(&proj.cf) {
        return None;
    }
    Some(format!(
        "closes a cycle in {} ({} already reaches {}): use a public door or inject the collaborator",
        manifest_path(&proj.lca),
        proj.ct,
        proj.cf
    ))
}

fn declare_changes(
    universe: &Universe,
    targets: Option<&[String]>,
    analysis: &Analysis,
) -> Result<(Vec<String>, Vec<String>), String> {
    let owned_scope;
    let scope: &[String] = match targets {
        Some(t) => t,
        None => {
            owned_scope = changed_files(universe);
            &owned_scope
        }
    };

    let mut graphs: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut pairs: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (dir, manifest) in &analysis.manifests {
        let mut g: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (cf, cts) in manifest.graph() {
            g.insert(cf, cts.into_iter().collect());
        }
        graphs.insert(dir.clone(), g);
        let mut ps = Vec::new();
        for (src, dsts) in &manifest.uses {
            for dst in dsts {
                ps.push((src.clone(), dst.clone()));
            }
        }
        pairs.insert(dir.clone(), ps);
    }

    let mut ordered: Vec<&Projection> = analysis
        .projections
        .iter()
        .filter(|p| !p.exempt() && within_any(&p.fact.src, scope))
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
    let mut lines: Vec<String> = Vec::new();
    let mut left: Vec<String> = Vec::new();

    for proj in ordered {
        let action = pairs.get(&proj.lca).map_or(
            EdgeAction::Declare(proj.cf.clone(), proj.ct.clone()),
            |ps| edge_action(ps, proj),
        );
        let needs_exports = missing_exports(&analysis.manifests, &plan_exports, proj);
        if matches!(action, EdgeAction::Covered) && needs_exports.is_empty() {
            continue;
        }
        let (edge, mut problem) = match action {
            EdgeAction::Covered => (None, unfixable(proj)),
            EdgeAction::Declare(s, t) => (Some((s, t)), unfixable(proj)),
            EdgeAction::Refuse(msg) => (None, Some(msg)),
        };
        if problem.is_none()
            && let Some((ref s, ref t)) = edge
            && s == &proj.cf
            && t == &proj.ct
        {
            let g_vec: BTreeMap<String, Vec<String>> = graphs
                .get(&proj.lca)
                .map(|g| {
                    g.iter()
                        .map(|(k, vs)| (k.clone(), vs.iter().cloned().collect()))
                        .collect()
                })
                .unwrap_or_default();
            problem = cycle_problem(&g_vec, proj);
        }

        if let Some(reason) = problem {
            left.push(format!(
                "{}:{} -> {}: left as an error, it {reason}",
                proj.fact.src, proj.fact.line, proj.fact.dst
            ));
            continue;
        }
        if let Some((source, target)) = edge {
            graphs
                .entry(proj.lca.clone())
                .or_default()
                .entry(proj.cf.clone())
                .or_default()
                .insert(proj.ct.clone());
            pairs
                .entry(proj.lca.clone())
                .or_default()
                .push((source.clone(), target.clone()));
            plan_uses
                .entry(proj.lca.clone())
                .or_default()
                .entry(source.clone())
                .or_default()
                .insert(target.clone());
            lines.push(format!(
                "{}: declared {source} -> {target}",
                manifest_path(&proj.lca)
            ));
        }
        for (directory, child) in needs_exports {
            plan_exports
                .entry(directory.clone())
                .or_default()
                .insert(child.clone());
            lines.push(format!("{}: exported {child}", manifest_path(&directory)));
        }
    }

    if plan_uses.is_empty() && plan_exports.is_empty() {
        return Ok((lines, left));
    }

    let mut dirs: BTreeSet<String> = plan_uses.keys().cloned().collect();
    dirs.extend(plan_exports.keys().cloned());

    let mut writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    for directory in dirs {
        let rel = manifest_path(&directory);
        let before = universe.load_text(&rel).unwrap_or_default();
        let mut after = before;
        let uses = plan_uses.get(&directory);
        let exports = plan_exports.get(&directory);
        if let Some(u) = uses {
            after = add_uses(&after, u);
        }
        if let Some(e) = exports {
            after = add_exports(&after, e);
        }
        let parsed: toml::Value = toml::from_str(&after)
            .map_err(|e| format!("{rel}: the declarations cannot be written: {e}"))?;
        let uses_ok = uses.is_none_or(|u| {
            let written = parsed
                .as_table()
                .and_then(|t| t.get("uses"))
                .and_then(toml::Value::as_table);
            let Some(tbl) = written else {
                return false;
            };
            u.iter().all(|(cf, cts)| {
                let Some(arr) = tbl.get(cf).and_then(toml::Value::as_array) else {
                    return false;
                };
                let present: FxHashSet<&str> = arr.iter().filter_map(toml::Value::as_str).collect();
                cts.iter().all(|ct| present.contains(ct.as_str()))
            })
        });
        let exports_ok = exports.is_none_or(|e| {
            let listed: FxHashSet<&str> = parsed
                .as_table()
                .and_then(|t| t.get("exports"))
                .and_then(toml::Value::as_array)
                .map(|arr| arr.iter().filter_map(toml::Value::as_str).collect())
                .unwrap_or_default();
            e.iter().all(|name| listed.contains(name.as_str()))
        });
        if !uses_ok || !exports_ok {
            return Err(format!(
                "{rel}: the declarations cannot be written; edit by hand"
            ));
        }
        writes.insert(universe.root.join(&rel), after);
    }
    universe
        .apply_writes(&writes, &[])
        .map_err(|e| format!("failed to write manifests: {e}"))?;
    Ok((lines, left))
}

/// Returns Ok((exit_code, stdout_lines, stderr_lines)) for `meizel sync`.
pub fn run_sync(
    universe: &Universe,
    targets: Option<&[String]>,
    do_declare: bool,
) -> Result<(i32, Vec<String>, Vec<String>), String> {
    let untracked = universe.untracked_files(SOURCE_EXTENSIONS);
    if !untracked.is_empty() {
        let sample = untracked
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "refusing to sync with {} untracked source/manifest file(s) (e.g. {sample}) invisible to git-indexed analysis; run 'git add -N {}' first so declarations for new files are not pruned",
            untracked.len(),
            untracked[0]
        ));
    }

    let (mut lines, cur_universe, analysis) = prune_manifests(universe)?;
    if !do_declare {
        return Ok((0, lines, Vec::new()));
    }
    let lowered = prune_debt(&cur_universe, &analysis)?;
    let needs_reanalyze = !lowered.is_empty();
    lines.extend(lowered);
    let (declared, left) = if needs_reanalyze {
        let fresh_universe = Universe::from_repo(&universe.root).map_err(|e| e.to_string())?;
        let fresh_analysis = engine::analyze(&fresh_universe, None)?;
        declare_changes(&fresh_universe, targets, &fresh_analysis)?
    } else {
        declare_changes(&cur_universe, targets, &analysis)?
    };
    lines.extend(declared);

    let mut stderr = Vec::new();
    let exit_code = if left.is_empty() {
        0
    } else {
        stderr.push(format!(
            "meizel: {} dependencies need a code change, not a declaration",
            left.len()
        ));
        1
    };
    lines.extend(left);
    Ok((exit_code, lines, stderr))
}

fn format_list(items: &[String]) -> String {
    let joined = items
        .iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[{joined}]")
}

fn render_manifest(
    exports: Option<&BTreeSet<String>>,
    uses: &BTreeMap<String, BTreeSet<String>>,
    loads: Option<&BTreeMap<String, Vec<String>>>,
    external: Option<&BTreeMap<String, String>>,
    dynamic_attrs: Option<&BTreeMap<String, String>>,
    debt: Option<&DebtTable>,
    roles: Option<&BTreeMap<String, Vec<String>>>,
) -> String {
    let mut blocks = Vec::new();
    if let Some(exp) = exports
        && !exp.is_empty()
    {
        let sorted: Vec<String> = exp.iter().cloned().collect();
        blocks.push(format!("exports = {}", format_list(&sorted)));
    }
    if !uses.is_empty() {
        let rows = uses
            .iter()
            .map(|(src, dsts)| {
                let sorted: Vec<String> = dsts.iter().cloned().collect();
                format!("\"{src}\" = {}", format_list(&sorted))
            })
            .collect::<Vec<_>>()
            .join("\n");
        blocks.push(format!("[uses]\n{rows}"));
    }
    if let Some(lds) = loads
        && !lds.is_empty()
    {
        let rows = lds
            .iter()
            .map(|(src, dirs)| format!("\"{src}\" = {}", format_list(dirs)))
            .collect::<Vec<_>>()
            .join("\n");
        blocks.push(format!("[loads]\n{rows}"));
    }
    for (table, entries) in [("external", external), ("dynamic-attrs", dynamic_attrs)] {
        if let Some(map) = entries
            && !map.is_empty()
        {
            let rows = map
                .iter()
                .map(|(src, reason)| format!("\"{src}\" = {}", format_json_string(reason)))
                .collect::<Vec<_>>()
                .join("\n");
            blocks.push(format!("[{table}]\n{rows}"));
        }
    }
    if let Some(rs) = roles
        && !rs.is_empty()
    {
        let rows = rs
            .iter()
            .map(|(role, names)| format!("{role} = {}", format_list(names)))
            .collect::<Vec<_>>()
            .join("\n");
        blocks.push(format!("[roles]\n{rows}"));
    }
    if let Some(dt) = debt
        && !dt.is_empty()
    {
        let rendered = set_debt("", dt);
        blocks.push(rendered.trim_end_matches('\n').to_string());
    }
    format!("{}\n", blocks.join("\n\n"))
}

fn reachable_skip(graph: &BTreeMap<String, Vec<String>>, start: &str, skip: (&str, &str)) -> bool {
    let mut seen: FxHashSet<&str> = FxHashSet::default();
    let mut queue = VecDeque::new();
    queue.push_back(start);
    while let Some(node) = queue.pop_front() {
        if let Some(targets) = graph.get(node) {
            for target in targets {
                if (node, target.as_str()) == skip {
                    continue;
                }
                if target == skip.1 {
                    return true;
                }
                if seen.insert(target.as_str()) {
                    queue.push_back(target.as_str());
                }
            }
        }
    }
    false
}

fn transitive_reduction_size(graph: &BTreeMap<String, Vec<String>>) -> usize {
    let comps = strongly_connected(graph);
    let mut in_comp: FxHashMap<&str, usize> = FxHashMap::default();
    for (idx, comp) in comps.iter().enumerate() {
        for member in comp {
            in_comp.insert(member.as_str(), idx);
        }
    }
    let mut kept = 0usize;
    for (node, targets) in graph {
        for target in targets {
            let same_scc = in_comp
                .get(node.as_str())
                .zip(in_comp.get(target.as_str()))
                .is_some_and(|(a, b)| a == b);
            if same_scc || !reachable_skip(graph, node, (node.as_str(), target.as_str())) {
                kept += 1;
            }
        }
    }
    kept
}

#[derive(Serialize)]
struct Witness {
    edge: String,
    fact: String,
}

#[derive(Serialize)]
struct ComponentReport {
    cycle: Vec<String>,
    intra_edges: usize,
    members: Vec<String>,
    witnesses: Vec<Witness>,
}

#[derive(Serialize)]
struct DirectoryReport {
    children: usize,
    components: Vec<ComponentReport>,
    edges: usize,
    production_components: Vec<ComponentReport>,
    production_edges: usize,
    reduced_edges: usize,
}

#[derive(Serialize)]
struct BlockedExport {
    child: String,
    directory: String,
    fact: String,
}

#[derive(Serialize)]
struct SummaryReport {
    blocked_exports: usize,
    cyclic_directories: usize,
    cyclic_directories_production_only: usize,
    directories_containing_python_anywhere: usize,
    directories_with_local_edges: usize,
    directories_with_python_files: usize,
    directories_with_typescript_files: usize,
    fact_edges: usize,
    fact_edges_by_kind: BTreeMap<String, usize>,
    local_edges: usize,
    local_edges_reduced: usize,
    source_files_by_backend: BTreeMap<String, usize>,
    violations_by_code: BTreeMap<String, usize>,
}

#[derive(Serialize)]
struct BootstrapReport {
    blocked_exports: Vec<BlockedExport>,
    cyclic_directories: Vec<String>,
    cyclic_directories_production_only: Vec<String>,
    directories: BTreeMap<String, DirectoryReport>,
    summary: SummaryReport,
}

fn build_graph(edges: &Edges<'_>, production: bool) -> BTreeMap<String, Vec<String>> {
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for ((cf, ct), facts) in edges {
        if !production || facts.iter().any(|f| !is_manifest_test_path(&f.src)) {
            graph.entry(cf.clone()).or_default().push(ct.clone());
        }
    }
    graph
}

fn build_components(
    graph: &BTreeMap<String, Vec<String>>,
    edges: &Edges<'_>,
) -> Vec<ComponentReport> {
    let mut report = Vec::new();
    for members in strongly_connected(graph) {
        let cycle = cycle_through(graph, &members);
        let inside: FxHashSet<&str> = members.iter().map(String::as_str).collect();
        let intra_edges = edges
            .keys()
            .filter(|(cf, ct)| inside.contains(cf.as_str()) && inside.contains(ct.as_str()))
            .count();
        let mut witnesses = Vec::new();
        for pair in cycle.windows(2) {
            let key = (pair[0].clone(), pair[1].clone());
            if let Some(facts) = edges.get(&key)
                && let Some(first) = facts.first()
            {
                witnesses.push(Witness {
                    edge: format!("{} -> {}", pair[0], pair[1]),
                    fact: format!(
                        "{}:{} -> {} ({})",
                        first.src, first.line, first.dst, first.detail
                    ),
                });
            }
        }
        let mut sorted_members = members;
        sorted_members.sort();
        report.push(ComponentReport {
            cycle,
            intra_edges,
            members: sorted_members,
            witnesses,
        });
    }
    report.sort_by_key(|b| std::cmp::Reverse(b.members.len()));
    report
}

fn format_py_dict(map: &BTreeMap<String, usize>) -> String {
    let inner = map
        .iter()
        .map(|(k, v)| format!("{}: {v}", py_repr(k)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{{inner}}}")
}

fn ancestors_of(directory: &str) -> Vec<String> {
    if directory.is_empty() {
        return vec![String::new()];
    }
    let parts: Vec<&str> = directory.split('/').collect();
    (0..=parts.len()).map(|i| parts[..i].join("/")).collect()
}

fn is_ts_candidate(path: &str) -> bool {
    (path.ends_with(".ts")
        || path.ends_with(".tsx")
        || path.ends_with(".mts")
        || path.ends_with(".cts"))
        && !path.ends_with(".d.ts")
        && !path.ends_with(".d.mts")
        && !path.ends_with(".d.cts")
}

/// Returns Ok(summary_line) for `meizel bootstrap --out <dir>`.
pub fn run_bootstrap(universe: &Universe, out_dir: &Path) -> Result<String, String> {
    let analysis = engine::analyze(universe, None)?;

    let mut grouped: BTreeMap<String, Edges<'_>> = BTreeMap::new();
    let mut exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut blocked: BTreeMap<(String, String), &Fact> = BTreeMap::new();
    for proj in &analysis.projections {
        if proj.exempt() {
            continue;
        }
        grouped
            .entry(proj.lca.clone())
            .or_default()
            .entry((proj.cf.clone(), proj.ct.clone()))
            .or_default()
            .push(&proj.fact);
        let last = proj.steps.len().saturating_sub(1);
        for (position, (directory, child)) in proj.steps.iter().enumerate() {
            if DOOR_FILES.contains(&child.as_str()) && position == last {
                continue;
            }
            if is_private_module(child) {
                blocked
                    .entry((directory.clone(), child.clone()))
                    .or_insert(&proj.fact);
            } else {
                exports
                    .entry(directory.clone())
                    .or_default()
                    .insert(child.clone());
            }
        }
    }

    let mut all_dirs: BTreeSet<String> = BTreeSet::new();
    all_dirs.extend(grouped.keys().cloned());
    all_dirs.extend(exports.keys().cloned());
    for (dir, m) in &analysis.manifests {
        if !m.loads.is_empty()
            || !m.external.is_empty()
            || !m.dynamic_attrs.is_empty()
            || !m.debt.is_empty()
            || !m.roles.is_empty()
        {
            all_dirs.insert(dir.clone());
        }
    }

    let mut writes: BTreeMap<PathBuf, String> = BTreeMap::new();
    for directory in &all_dirs {
        let mut uses: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Some(edges) = grouped.get(directory) {
            for (cf, ct) in edges.keys() {
                uses.entry(cf.clone()).or_default().insert(ct.clone());
            }
        }
        let m = analysis.manifests.get(directory);
        let content = render_manifest(
            exports.get(directory),
            &uses,
            m.map(|x| &x.loads),
            m.map(|x| &x.external),
            m.map(|x| &x.dynamic_attrs),
            m.map(|x| &x.debt),
            m.map(|x| &x.roles),
        );
        writes.insert(out_dir.join(manifest_path(directory)), content);
    }
    let written = writes.len();

    let mut directories: BTreeMap<String, DirectoryReport> = BTreeMap::new();
    for (dir, edges) in &grouped {
        let everything = build_graph(edges, false);
        let production = build_graph(edges, true);
        let children = universe.children.get(dir).map_or(0, Vec::len);
        let production_edges: usize = production.values().map(Vec::len).sum();
        directories.insert(
            dir.clone(),
            DirectoryReport {
                children,
                components: build_components(&everything, edges),
                edges: edges.len(),
                production_components: build_components(&production, edges),
                production_edges,
                reduced_edges: transitive_reduction_size(&everything),
            },
        );
    }

    let python_dirs: BTreeSet<String> = universe
        .files_sorted
        .iter()
        .filter(|p| p.ends_with(".py"))
        .map(|p| crate::model::parent_of(p).to_string())
        .collect();
    let above_python: BTreeSet<String> = python_dirs.iter().flat_map(|d| ancestors_of(d)).collect();
    let ts_dirs: BTreeSet<String> = universe
        .files_sorted
        .iter()
        .filter(|p| is_ts_candidate(p))
        .map(|p| crate::model::parent_of(p).to_string())
        .collect();

    let cyclic_directories: Vec<String> = directories
        .iter()
        .filter(|(_, r)| !r.components.is_empty())
        .map(|(d, _)| d.clone())
        .collect();
    let cyclic_directories_production_only: Vec<String> = directories
        .iter()
        .filter(|(_, r)| !r.production_components.is_empty())
        .map(|(d, _)| d.clone())
        .collect();

    let mut source_files_by_backend = BTreeMap::new();
    source_files_by_backend.insert("python_ast".to_string(), 0usize);
    source_files_by_backend.insert("typescript_compiler_ast".to_string(), 0usize);
    for scan in analysis.scans.values() {
        let key = match scan.language {
            Language::Python => "python_ast",
            Language::TypeScript => "typescript_compiler_ast",
        };
        *source_files_by_backend.entry(key.to_string()).or_insert(0) += 1;
    }

    let mut fact_edges_by_kind = BTreeMap::new();
    for fact in &analysis.facts {
        *fact_edges_by_kind
            .entry(fact.kind.as_str().to_string())
            .or_insert(0) += 1;
    }
    let mut violations_by_code = BTreeMap::new();
    let mut violations_order: Vec<(crate::model::Code, usize)> = Vec::new();
    for diag in &analysis.diagnostics {
        *violations_by_code
            .entry(diag.code.as_str().to_string())
            .or_insert(0) += 1;
        if let Some((_, count)) = violations_order.iter_mut().find(|(c, _)| *c == diag.code) {
            *count += 1;
        } else {
            violations_order.push((diag.code, 1));
        }
    }

    let local_edges: usize = directories.values().map(|r| r.edges).sum();
    let local_edges_reduced: usize = directories.values().map(|r| r.reduced_edges).sum();
    let blocked_exports: Vec<BlockedExport> = blocked
        .into_iter()
        .map(|((directory, child), fact)| BlockedExport {
            child,
            directory,
            fact: format!("{}:{} -> {}", fact.src, fact.line, fact.dst),
        })
        .collect();

    let summary = SummaryReport {
        blocked_exports: blocked_exports.len(),
        cyclic_directories: cyclic_directories.len(),
        cyclic_directories_production_only: cyclic_directories_production_only.len(),
        directories_containing_python_anywhere: above_python.len(),
        directories_with_local_edges: directories.len(),
        directories_with_python_files: python_dirs.len(),
        directories_with_typescript_files: ts_dirs.len(),
        fact_edges: analysis.facts.len(),
        fact_edges_by_kind,
        local_edges,
        local_edges_reduced,
        source_files_by_backend,
        violations_by_code,
    };

    let message = [
        format!(
            "meizel: wrote {written} manifests and report.json under {}",
            out_dir.display()
        ),
        format!(
            "  source_files_by_backend: {}",
            format_py_dict(&summary.source_files_by_backend)
        ),
        format!(
            "  directories_with_typescript_files: {}",
            summary.directories_with_typescript_files
        ),
        format!(
            "  directories_with_python_files: {}",
            summary.directories_with_python_files
        ),
        format!(
            "  directories_containing_python_anywhere: {}",
            summary.directories_containing_python_anywhere
        ),
        format!(
            "  directories_with_local_edges: {}",
            summary.directories_with_local_edges
        ),
        format!("  fact_edges: {}", summary.fact_edges),
        format!(
            "  fact_edges_by_kind: {{{}}}",
            summary
                .fact_edges_by_kind
                .iter()
                .map(|(k, v)| format!("<FactKind.{}: '{k}'>: {v}", k.to_ascii_uppercase()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!("  local_edges: {}", summary.local_edges),
        format!("  local_edges_reduced: {}", summary.local_edges_reduced),
        format!("  cyclic_directories: {}", summary.cyclic_directories),
        format!(
            "  cyclic_directories_production_only: {}",
            summary.cyclic_directories_production_only
        ),
        format!("  blocked_exports: {}", summary.blocked_exports),
        format!(
            "  violations_by_code: {{{}}}",
            violations_order
                .iter()
                .map(|(code, count)| format!(
                    "<Code.{}: '{}'>: {count}",
                    code.py_name(),
                    code.as_str()
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ]
    .join("\n");

    let report = BootstrapReport {
        blocked_exports,
        cyclic_directories,
        cyclic_directories_production_only,
        directories,
        summary,
    };
    let report_json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize report: {e}"))?;
    writes.insert(out_dir.join("report.json"), format!("{report_json}\n"));

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("{}: cannot create directory: {e}", out_dir.display()))?;
    universe
        .apply_writes(&writes, &[])
        .map_err(|e| format!("failed to write bootstrap output: {e}"))?;
    Ok(message)
}
