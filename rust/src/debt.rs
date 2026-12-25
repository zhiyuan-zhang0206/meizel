use std::collections::BTreeMap;

use crate::model::{Code, DEBTABLE_CODES, py_repr};

pub const TABLE_KEY: &str = "debt";
pub const UNREVIEWED: &str = "unreviewed:";
pub const SHAPES: &[&str] = &["waits for "];
const ENTRY_FIELDS: &[&str] = &["count", "owner", "until"];
const SEPARATOR: &str = " -> ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebtEntry {
    pub count: usize,
    pub owner: String,
    pub until: String,
}

pub type DebtTable = BTreeMap<Code, BTreeMap<String, DebtEntry>>;

pub fn has_shape(until: &str) -> bool {
    SHAPES.iter().any(|s| until.starts_with(s)) || until.starts_with(UNREVIEWED)
}

pub fn waits_for_nothing(until: &str) -> bool {
    let head = until.split_once(':').map_or(until, |(h, _)| h);
    head.starts_with(SHAPES[0]) && head.to_lowercase().contains("nothing")
}

pub fn file_key(owner: &str, path: &str, what: &str) -> String {
    let rel = if owner.is_empty() {
        path
    } else if path.len() > owner.len()
        && path.starts_with(owner)
        && path.as_bytes()[owner.len()] == b'/'
    {
        &path[owner.len() + 1..]
    } else {
        path
    };
    format!("{rel}#{what}")
}

pub fn source_of(owner: &str, code: Code, key: &str) -> String {
    let head = if code.is_edge() {
        key.split_once(SEPARATOR).map_or(key, |(h, _)| h)
    } else {
        key.split_once('#').map_or(key, |(h, _)| h)
    };
    if owner.is_empty() {
        head.to_string()
    } else {
        format!("{owner}/{head}")
    }
}

pub fn local_edge(key: &str) -> (String, String) {
    let edge = key.split_once('#').map_or(key, |(h, _)| h);
    let (src, dst) = edge.split_once(SEPARATOR).unwrap_or((edge, ""));
    let cf = src.split_once('/').map_or(src, |(h, _)| h);
    let ct = dst.split_once('/').map_or(dst, |(h, _)| h);
    (cf.to_string(), ct.to_string())
}

fn key_problem(code: Code, key: &str) -> Option<String> {
    if code.is_edge() {
        let (head, name) = match key.split_once('#') {
            Some((h, n)) => (h, n),
            None => (key, ""),
        };
        let (src, dst) = head.split_once(SEPARATOR).unwrap_or(("", ""));
        if src.is_empty() || dst.is_empty() {
            return Some("an edge debt is written `source -> target`".to_string());
        }
        if code == Code::PrivateName && name.is_empty() {
            return Some("a private-name debt is written `source -> target#name`".to_string());
        }
        if code != Code::PrivateName && !name.is_empty() {
            return Some(format!(
                "a {} debt is written `source -> target` with no name",
                code.as_str()
            ));
        }
        return None;
    }
    match key.split_once('#') {
        Some((file, what)) if !file.is_empty() && !what.is_empty() => None,
        _ => Some(format!("a {} debt is written `file#form`", code.as_str())),
    }
}

fn read_text_field(
    value: &toml::Value,
    field: &str,
    where_: &str,
    report: &mut dyn FnMut(String),
) -> Option<String> {
    let Some(s) = value.as_str() else {
        report(format!("{where_}: {field} must be a string"));
        return None;
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        report(format!(
            "{where_}: {field} must not be empty; leave it out instead"
        ));
        return None;
    }
    Some(trimmed.to_string())
}

pub fn read_entry(
    value: &toml::Value,
    where_: &str,
    report: &mut dyn FnMut(String),
) -> Option<DebtEntry> {
    if let Some(n) = value.as_integer() {
        if n < 1 {
            report(format!("{where_}: the count must be a positive integer"));
            return None;
        }
        return Some(DebtEntry {
            count: n as usize,
            owner: String::new(),
            until: String::new(),
        });
    }
    let Some(table) = value.as_table() else {
        report(format!(
            "{where_}: the count must be a positive integer, or a table with `count` in it"
        ));
        return None;
    };
    let mut unknown: Vec<&str> = table
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !ENTRY_FIELDS.contains(k))
        .collect();
    if !unknown.is_empty() {
        unknown.sort();
        report(format!(
            "{where_}: {} is not an entry field; the fields are {}",
            unknown.join(", "),
            ENTRY_FIELDS.join(", ")
        ));
        return None;
    }
    let Some(count) = table
        .get("count")
        .and_then(|v| v.as_integer())
        .filter(|&n| n >= 1)
    else {
        report(format!("{where_}: the count must be a positive integer"));
        return None;
    };
    let owner = match table.get("owner") {
        None => Some(String::new()),
        Some(v) => read_text_field(v, "owner", where_, report),
    }?;
    let until = match table.get("until") {
        None => Some(String::new()),
        Some(v) => read_text_field(v, "until", where_, report),
    }?;
    Some(DebtEntry {
        count: count as usize,
        owner,
        until,
    })
}

pub fn parse_debt(table: &toml::Value, report: &mut dyn FnMut(String)) -> DebtTable {
    let Some(tbl) = table.as_table() else {
        report("[debt] must be a table".to_string());
        return DebtTable::new();
    };
    let mut result = DebtTable::new();
    for (name, rows_val) in tbl {
        let Some(code) = DEBTABLE_CODES.iter().copied().find(|c| c.as_str() == name) else {
            let mut known: Vec<&str> = DEBTABLE_CODES.iter().map(|c| c.as_str()).collect();
            known.sort();
            report(format!(
                "[debt.{name}] is not a code that can be recorded; the codes are {}",
                known.join(", ")
            ));
            continue;
        };
        let Some(rows) = rows_val.as_table() else {
            report(format!("[debt.{name}] must be a table of `key = count`"));
            continue;
        };
        let mut kept = BTreeMap::new();
        for (key, value) in rows {
            let where_ = format!("[debt.{}] {}", code.as_str(), py_repr(key));
            if let Some(problem) = key_problem(code, key) {
                report(format!("{where_}: {problem}"));
                continue;
            }
            if let Some(entry) = read_entry(value, &where_, report) {
                kept.insert(key.clone(), entry);
            }
        }
        if !kept.is_empty() {
            result.insert(code, kept);
        }
    }
    result
}

pub fn total(table: &DebtTable) -> usize {
    table
        .values()
        .flat_map(|rows| rows.values())
        .map(|e| e.count)
        .sum()
}

pub fn unowned(table: &DebtTable) -> (usize, usize) {
    let mut entries = 0;
    let mut occ = 0;
    for rows in table.values() {
        for e in rows.values() {
            if e.owner.is_empty() {
                entries += 1;
                occ += e.count;
            }
        }
    }
    (entries, occ)
}

pub fn without_until(table: &DebtTable) -> (usize, usize) {
    let mut entries = 0;
    let mut occ = 0;
    for rows in table.values() {
        for e in rows.values() {
            if e.until.is_empty() {
                entries += 1;
                occ += e.count;
            }
        }
    }
    (entries, occ)
}

pub fn unreviewed(table: &DebtTable) -> (usize, usize) {
    let mut entries = 0;
    let mut occ = 0;
    for rows in table.values() {
        for e in rows.values() {
            if e.until.starts_with(UNREVIEWED) {
                entries += 1;
                occ += e.count;
            }
        }
    }
    (entries, occ)
}

pub fn patch_what(code: Code) -> &'static str {
    match code {
        Code::FirstPartyPatch => "first-party",
        Code::StdlibPatch => "standard-library",
        Code::ThirdPartyPatch => "third-party",
        Code::EnvPatch => "the environment",
        Code::UnresolvedPatch => "an unresolved target",
        _ => "",
    }
}

pub fn patch_hints(code: Code, imported: bool) -> Vec<String> {
    let mut hints = match code {
        Code::PatchRaisingFalse => vec![
            "why: `raising=False` turns a patch of a name that no longer exists into a silent no-op, so the test keeps passing while it stops testing what it claims".to_string(),
            "instead: inject the dependency as a parameter; a name that is optional by design is asserted to exist before it is patched, or the test builds the object that lacks it. `missing-patch-target` is the same defect on a first-party module and cannot be recorded".to_string(),
            "see: docs/conventions/python-conventions.md#test-seams-in-another-shape".to_string(),
        ],
        Code::TestSubclassOverride => vec![
            "why: a test class that overrides one method of production code replaces behavior by name, a patch in another spelling; later changes of the base silently stop being tested".to_string(),
            "instead: give the production class the value it reads as a constructor field and build the real class with it; lift the overridden decision into a pure function; make the fault with a real resource; only a fault no real resource can make takes a narrow Protocol in base/ with its fake in base's tests/".to_string(),
            "see: docs/conventions/python-conventions.md#test-seams-in-another-shape".to_string(),
        ],
        Code::FirstPartyPatch => vec![
            "do not patch first-party code: split the code under test into a public facade and an implementation whose dependencies are explicit parameters, and let the test pass the fake in directly".to_string(),
        ],
        Code::StdlibPatch => vec![
            "do not patch the standard library: the code under test takes the dependency (a clock, a sleeper, a file opener) as an explicit parameter, and the test passes the fake in directly".to_string(),
        ],
        Code::ThirdPartyPatch => vec![
            "do not patch a third-party package: wrap it behind a first-party seam whose dependency is an explicit parameter, and let the test pass the fake in directly".to_string(),
        ],
        Code::EnvPatch => vec![
            "do not patch the environment: read the setting once at the boundary and pass the value in as an explicit parameter".to_string(),
        ],
        Code::UnresolvedPatch => vec![
            "the target of this patch is not an imported module or object, so what it replaces is invisible to the checker: inject the dependency as an explicit parameter instead of patching it".to_string(),
        ],
        _ => vec![],
    };
    if imported {
        hints.push(
            "target is an imported binding on this module rather than defined here; patch the defining module or inject the dependency".to_string(),
        );
    }
    hints
}
