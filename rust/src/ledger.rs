use std::collections::{BTreeMap, BTreeSet};

use crate::debt::{self, DebtEntry};
use crate::manifest::Manifest;
use crate::model::{Code, Diagnostic, FileScan, py_repr};

const UNTIL_EXPLANATION: &str = "`until` answers one question: what has to change before this entry can be deleted.\n\
Write the condition in the waiting shape, and check it against the code or the installed\n\
dependency -- a sentence copied from a neighbour is worth nothing, because the next reader\n\
will trust it and stop looking.\n\
\n\
\x20\x20until = \"waits for <the condition that ends it>: <why it cannot happen yet>\"\n\
\x20\x20\x20\x20\x20\x20Something that could arrive. A symbol that becomes an injectable parameter, an\n\
\x20\x20\x20\x20\x20\x20upstream release that adds the seam, another component's conversion that turns\n\
\x20\x20\x20\x20\x20\x20this read into a value, a package move that makes the edge declarable. Name\n\
\x20\x20\x20\x20\x20\x20what you checked today -- the file and function, the installed version's\n\
\x20\x20\x20\x20\x20\x20source, the checker's own rule -- so the next reader re-checks it in one step\n\
\x20\x20\x20\x20\x20\x20instead of redoing the work.\n\
\n\
Do not invent an `until` to get past this line. An invented one reads like\n\
knowledge, and is worse than the bare count it replaces. If you cannot say what\n\
would end the entry, that is a finding, not a failure: it means the entry is a\n\
design boundary rather than debt, and belongs in `[roots]` or the positive rule\n\
that licenses it. Fix it in the same change when the fix is small; otherwise\n\
send the evidence -- manifest path, the code it points at, what you checked, what\n\
you ruled out -- to the lane that owns the entry, and let it decide. One message\n\
beats a wrong sentence that outlives us both.";

const OWNER_EXPLANATION: &str = "`owner` is who re-reads the entry, not who owes it. It names the task that will come\n\
back to the `until` and say whether it still holds -- a task lives longer than the\n\
agent that works it, and it can be handed over, so the id here is a task id\n\
(`#1002`), never an agent id, even though both look like `#1234`.\n\
\n\
If the entry is leaving in this change, delete it instead of naming an owner for it.";

const SHAPE_EXPLANATION: &str = "`until` has one reviewed shape because every debt entry names what retires it.\n\
\n\
\x20\x20until = \"waits for <the condition that ends it>: <why it cannot happen yet>\"\n\
\x20\x20\x20\x20\x20\x20Something will arrive, and the next reader can check whether it has.\n\
\n\
A permanent boundary is not debt: declare a host or composition root under `[roots]`, or\n\
repay the read by capability injection. `unreviewed:` is the marker `debt record` writes\n\
and is not a reviewed shape.";

const CONTRADICTION_EXPLANATION: &str = "The head of an `until` -- everything before the colon -- names the condition that ends\n\
the entry: `waits for <condition>` says something will arrive and names it, so a head\n\
saying nothing can arrive claims a permanent exemption in the waiting shape's words.\n\
\n\
Name the condition the entry is really waiting for, or if the site is a genuine host or\n\
composition boundary, declare it positively under `[roots]` instead of recording `[debt]`.\n\
The argument for why the condition has not arrived yet belongs after the colon.";

const BARE_FOOTER: &str = "These are errors, not warnings: the check fails and CI reports it, so the fix is not\n\
optional. If an entry is not in your lane -- `owner` names another task -- do not\n\
edit it and do not widen the rule: send one message to that task and leave the entry\n\
alone. Two lanes editing one manifest is how edits get lost.";

fn block(text: &str) -> String {
    let mut lines = text.lines();
    let Some(first) = lines.next() else {
        return String::new();
    };
    let mut out = first.to_string();
    for line in lines {
        out.push('\n');
        if !line.is_empty() {
            out.push_str("    ");
            out.push_str(line);
        }
    }
    out
}

fn missing_faults(entry: &DebtEntry) -> Vec<&'static str> {
    let mut faults = Vec::new();
    if entry.owner.is_empty() {
        faults.push("owner");
    }
    if entry.until.is_empty() {
        faults.push("until");
    } else if !debt::has_shape(&entry.until) {
        faults.push("shape");
    } else if debt::waits_for_nothing(&entry.until) {
        faults.push("contradiction");
    }
    faults
}

fn bare_message(code: Code, key: &str, missing: &[&str]) -> String {
    let cs = code.as_str();
    let kr = py_repr(key);
    if missing == ["contradiction"] {
        return format!(
            "{cs} {kr} waits for nothing: `until` begins `waits for ` and then says nothing can arrive -- name the condition it waits for, or declare a permanent boundary under `[roots]` instead of `[debt]`."
        );
    }
    if missing == ["shape"] {
        return format!(
            "{cs} {kr} states an exit condition in no shape this tool reads: `until` must begin with `waits for ...:`."
        );
    }
    if missing.len() == 2 && missing.contains(&"owner") && missing.contains(&"until") {
        return format!(
            "{cs} {kr} records debt with no owner and no exit condition: `owner` and `until` are missing."
        );
    }
    if missing == ["until"] {
        return format!("{cs} {kr} records debt with no exit condition: `until` is missing.");
    }
    if missing == ["owner"] {
        return format!("{cs} {kr} records debt with no owner.");
    }
    format!("{cs} {kr} records debt with no owner and no readable exit condition.")
}

pub fn bare_entries(manifests: &BTreeMap<String, Manifest>) -> Vec<Diagnostic> {
    let mut rows: Vec<(Diagnostic, Vec<&'static str>)> = Vec::new();
    for manifest in manifests.values() {
        for (&code, table) in &manifest.debt {
            for (key, entry) in table {
                let missing = missing_faults(entry);
                if !missing.is_empty() {
                    rows.push((
                        Diagnostic::plain(
                            manifest.path(),
                            manifest.debt_line(code, key),
                            Code::BareDebt,
                            bare_message(code, key, &missing),
                        ),
                        missing,
                    ));
                }
            }
        }
    }
    rows.sort_by(|a, b| {
        a.0.path
            .cmp(&b.0.path)
            .then(a.0.line.cmp(&b.0.line))
            .then(a.0.code.cmp(&b.0.code))
            .then(a.0.message.cmp(&b.0.message))
    });
    let explanations: &[(&str, &str)] = &[
        ("until", UNTIL_EXPLANATION),
        ("owner", OWNER_EXPLANATION),
        ("shape", SHAPE_EXPLANATION),
        ("contradiction", CONTRADICTION_EXPLANATION),
    ];
    let mut shown = BTreeSet::new();
    let mut found = Vec::with_capacity(rows.len());
    for (idx, (mut d, missing)) in rows.into_iter().enumerate() {
        let mut hints = Vec::new();
        for &(fault, text) in explanations {
            if missing.contains(&fault) && shown.insert(fault) {
                hints.push(block(text));
            }
        }
        if idx == 0 {
            hints.push(block(BARE_FOOTER));
        }
        d.hints = hints;
        found.push(d);
    }
    found
}

pub fn legal_read_recorded(manifests: &BTreeMap<String, Manifest>) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    for manifest in manifests.values() {
        let Some(rows) = manifest.debt.get(&Code::AmbientRead) else {
            continue;
        };
        for (name, root) in &manifest.roots {
            let mut kinds = root.kinds.clone();
            kinds.sort();
            for kind in kinds {
                let prefix = format!("{name}#{kind} ");
                for key in rows.keys() {
                    if key.starts_with(&prefix) {
                        found.push(Diagnostic::with_hints(
                            manifest.path(),
                            manifest.debt_line(Code::AmbientRead, key),
                            Code::LegalReadRecorded,
                            format!(
                                "[roots] {} declares `{kind}`, and {} records that read as debt",
                                py_repr(name),
                                py_repr(key)
                            ),
                            vec![
                                "delete the entry: one read cannot be licensed by [roots] and paid for as debt at once; `debt prune` drops it, and a full check calls it paid until then".to_string(),
                            ],
                        ));
                    }
                }
            }
        }
    }
    found
}

pub fn reconcile(
    diagnostics: &[Diagnostic],
    manifests: &BTreeMap<String, Manifest>,
    in_scope: &dyn Fn(&str) -> bool,
) -> Vec<Diagnostic> {
    let mut groups: BTreeMap<(String, Code, String), Vec<Diagnostic>> = BTreeMap::new();
    let mut failing = Vec::new();
    for d in diagnostics {
        if let Some(ref dk) = d.debt {
            groups
                .entry((dk.owner.clone(), d.code, dk.key.clone()))
                .or_default()
                .push(d.clone());
        } else {
            failing.push(d.clone());
        }
    }
    failing.extend(bare_entries(manifests));
    for ((owner, code, key), found) in &groups {
        let manifest = manifests.get(owner);
        let recorded = manifest
            .and_then(|m| m.debt.get(code))
            .and_then(|r| r.get(key))
            .map(|e| e.count)
            .unwrap_or(0);
        if found.len() > recorded {
            let mut notes = Vec::new();
            if recorded > 0 {
                notes.push(format!("{recorded} recorded, {} found", found.len()));
            }
            if let Some(m) = manifest
                && !m.debt.is_empty()
            {
                notes.push(m.owner_hint());
            }
            for d in found {
                let mut copy = d.clone();
                copy.hints.extend(notes.iter().cloned());
                failing.push(copy);
            }
        }
    }
    for manifest in manifests.values() {
        for (&code, rows) in &manifest.debt {
            if matches!(code, Code::StaleExport | Code::DomainSubsetLeak) && !in_scope("") {
                continue;
            }
            for (key, entry) in rows {
                let source = debt::source_of(&manifest.directory, code, key);
                let remaining = groups
                    .get(&(manifest.directory.clone(), code, key.clone()))
                    .map(|v| v.len())
                    .unwrap_or(0);
                if remaining >= entry.count || !in_scope(&source) {
                    continue;
                }
                failing.push(Diagnostic::with_hints(
                    manifest.path(),
                    manifest.debt_line(code, key),
                    Code::DebtPaid,
                    format!(
                        "{} debt {}: {} recorded but {remaining} remain",
                        code.as_str(),
                        py_repr(key),
                        entry.count
                    ),
                    vec!["run `python -m meizel debt prune` to lower the baseline".to_string()],
                ));
            }
        }
    }
    failing
}

fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

pub fn account_line(
    manifests: &BTreeMap<String, Manifest>,
    scans: &BTreeMap<String, FileScan>,
) -> String {
    let debts: usize = manifests.values().map(|m| debt::total(&m.debt)).sum();
    let recorded = manifests.values().filter(|m| !m.debt.is_empty()).count();
    let (mut entries, mut occ) = (0, 0);
    let (mut unstated, mut unstated_occ) = (0, 0);
    let (mut unread, mut unread_occ) = (0, 0);
    for m in manifests.values() {
        let (a, b) = debt::unowned(&m.debt);
        entries += a;
        occ += b;
        let (c, d) = debt::without_until(&m.debt);
        unstated += c;
        unstated_occ += d;
        let (e, f) = debt::unreviewed(&m.debt);
        unread += e;
        unread_occ += f;
    }
    let mut out = String::new();
    if debts > 0 {
        out.push_str(&format!(
            "; {} {} in {}",
            counted(debts, "recorded debt", "recorded debts"),
            if debts == 1 { "remains" } else { "remain" },
            counted(recorded, "ratchet directory", "ratchet directories")
        ));
    }
    if entries > 0 {
        out.push_str(&format!(
            "; {} ({}) {} no owner",
            counted(entries, "entry", "entries"),
            counted(occ, "occurrence", "occurrences"),
            if entries == 1 { "names" } else { "name" }
        ));
    }
    if unstated > 0 {
        out.push_str(&format!(
            "; {} ({}) {} no exit condition",
            counted(unstated, "entry", "entries"),
            counted(unstated_occ, "occurrence", "occurrences"),
            if unstated == 1 { "states" } else { "state" }
        ));
    }
    if unread > 0 {
        out.push_str(&format!(
            "; {} ({}) {} an unreviewed exit condition",
            counted(unread, "entry", "entries"),
            counted(unread_occ, "occurrence", "occurrences"),
            if unread == 1 { "carries" } else { "carry" }
        ));
    }
    let injected: usize = scans.values().map(|s| s.injected.len()).sum();
    if injected > 0 {
        out.push_str(&format!(
            "; {} declared an injected callable, not a read",
            counted(injected, "site", "sites")
        ));
    }
    out
}
