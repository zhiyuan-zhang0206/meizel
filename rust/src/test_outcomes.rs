//! Validate runner evidence and determine which files earned reusable passes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use serde_json::Value;

use crate::cmd_tests::date_to_jdn;

#[derive(Default)]
pub(crate) struct ParsedReports {
    pub(crate) outcomes: BTreeMap<String, String>,
    pub(crate) diagnostics: BTreeSet<&'static str>,
    pub(crate) durations: BTreeMap<String, f64>,
}

pub(crate) struct RunAssessment<'a> {
    pub(crate) diagnostics: Vec<String>,
    pub(crate) recordable: Vec<String>,
    pub(crate) strict_ok: bool,
    pub(crate) completed_day: Option<&'a str>,
    pub(crate) active: bool,
}

fn outcome(verdicts: &BTreeSet<&str>) -> &'static str {
    if verdicts.contains("failed") {
        "failed"
    } else if verdicts.contains("partial") || verdicts.contains("passed") && verdicts.len() > 1 {
        "partial"
    } else if verdicts.contains("passed") {
        "passed"
    } else {
        "skipped"
    }
}

struct ReportReader<'a> {
    root: &'a Path,
    package: &'a Path,
    known: BTreeSet<&'a str>,
    pytest_modules: Option<BTreeMap<String, BTreeSet<&'a str>>>,
    report: ParsedReports,
}

impl ReportReader<'_> {
    fn put(&mut self, path: String, verdict: &str) {
        let verdict = if let Some(previous) = self.report.outcomes.get(&path) {
            let combined = outcome(&BTreeSet::from([previous.as_str(), verdict]));
            if self.pytest_modules.is_none() {
                self.diagnostic("duplicate-report-file");
            }
            combined
        } else {
            verdict
        };
        self.report.outcomes.insert(path, verdict.to_owned());
    }

    fn diagnostic(&mut self, code: &'static str) {
        self.report.diagnostics.insert(code);
    }

    fn report_path(&mut self, raw: Option<&str>) -> Option<String> {
        let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
            self.diagnostic("unmapped-report-file");
            return None;
        };
        let path = Path::new(raw);
        // A symlink followed by '..' cannot be safely simplified to a tracked path.
        if raw.contains(['\0', '\\'])
            || raw.starts_with("//")
            || path.components().any(|part| part == Component::ParentDir)
        {
            self.diagnostic("outside-report-file");
            return None;
        }
        let candidates: BTreeSet<String> = [self.root.to_path_buf(), self.root.join(self.package)]
            .iter()
            .filter_map(|base| {
                let full = base.join(path);
                let relative = full.strip_prefix(self.root).ok()?;
                Some(path_string(relative))
            })
            .collect();
        let mut matches = candidates
            .iter()
            .filter(|name| self.known.contains(name.as_str()));
        if let Some(first) = matches.next() {
            if matches.next().is_none() {
                return Some(first.clone());
            }
            self.diagnostic("ambiguous-report-file");
        } else if candidates.is_empty() {
            self.diagnostic("outside-report-file");
        } else {
            self.diagnostic("reported-unexpected-files");
        }
        None
    }

    fn case_path(&mut self, case: &XmlElement) -> Option<String> {
        let Some(modules) = &self.pytest_modules else {
            return self.report_path(case.attr("file"));
        };
        let mut candidates = BTreeSet::new();
        let classname = case.attr("classname").unwrap_or_default();
        let mut prefix = classname;
        // Dotted filenames and nested classes can make several prefixes valid.
        while !prefix.is_empty() {
            if let Some(paths) = modules.get(prefix) {
                candidates.extend(paths.iter().copied());
            }
            prefix = prefix.rsplit_once('.').map_or("", |(parent, _)| parent);
        }
        if let Some(file) = case.attr("file") {
            let path = self.report_path(Some(file))?;
            if !candidates.is_empty() && !candidates.contains(path.as_str()) {
                self.diagnostic("ambiguous-report-file");
                return None;
            }
            return Some(path);
        }
        if classname.is_empty() {
            return self.report_path(case.attr("name"));
        }
        if candidates.len() == 1 {
            return candidates.first().map(|path| (*path).to_owned());
        }
        self.diagnostic(if candidates.is_empty() {
            "unmapped-report-file"
        } else {
            "ambiguous-report-file"
        });
        None
    }
}

fn path_string(path: &Path) -> String {
    let parts: Vec<_> = path.iter().map(|part| part.to_string_lossy()).collect();
    if parts.is_empty() {
        ".".into()
    } else {
        parts.join("/")
    }
}

fn pytest_modules<'a>(
    known: &BTreeSet<&'a str>,
    package: &Path,
) -> BTreeMap<String, BTreeSet<&'a str>> {
    let mut modules = BTreeMap::<String, BTreeSet<&str>>::new();
    let package = if package == Path::new(".") {
        Path::new("")
    } else {
        package
    };
    for &test in known {
        for prefix in [Path::new(""), package] {
            if let Ok(relative) = Path::new(test).strip_prefix(prefix) {
                let name = path_string(relative);
                let module = name.strip_suffix(".py").unwrap_or(&name).replace('/', ".");
                modules.entry(module).or_default().insert(test);
            }
        }
    }
    modules
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn vitest_json(reader: &mut ReportReader<'_>, text: &str) -> Option<()> {
    let report: Value = serde_json::from_str(text).ok()?;
    let success = report.get("success")?.as_bool()?;
    let suites = report.get("testResults")?.as_array()?;
    if !success {
        reader.diagnostic("runner-report-unsuccessful");
    }
    if truthy(&report["numRuntimeErrorTestSuites"]) || truthy(&report["wasInterrupted"]) {
        reader.diagnostic("runner-global-error");
    }
    let mut total = 0;
    let mut passed = 0;
    let mut failed = 0;
    for suite in suites {
        let name = suite.get("name")?.as_str()?;
        let status = suite.get("status")?.as_str()?;
        let assertions = suite.get("assertionResults")?.as_array()?;
        let mut verdicts = match status {
            "passed" | "failed" => BTreeSet::new(),
            "skipped" | "pending" | "todo" | "disabled" => BTreeSet::from(["skipped"]),
            _ => return None,
        };
        let file_error = truthy(&suite["message"]);
        for assertion in assertions {
            let verdict = assertion.get("status")?.as_str()?;
            total += 1;
            let mapped = match verdict {
                "passed" => {
                    passed += 1;
                    "passed"
                }
                "failed" => {
                    failed += 1;
                    "failed"
                }
                "skipped" | "pending" | "todo" | "disabled" => "skipped",
                _ => return None,
            };
            if let Some(name) = assertion.get("fullName").filter(|name| !name.is_null()) {
                name.as_str()?;
            }
            verdicts.insert(if truthy(&assertion["failureMessages"]) {
                "failed"
            } else {
                mapped
            });
        }
        // Vitest reports file-level errors separately from failed assertions.
        if file_error || (status == "failed" && !verdicts.contains("failed")) {
            reader.diagnostic("runner-global-error");
        }
        if status == "failed" || file_error {
            verdicts.insert("failed");
        }
        if let Some(path) = reader.report_path(Some(name)) {
            reader.put(path, outcome(&verdicts));
        }
    }
    for (field, count) in [
        ("numTotalTests", total),
        ("numPassedTests", passed),
        ("numFailedTests", failed),
    ] {
        if let Some(value) = report.get(field)
            && value.as_u64() != Some(count)
        {
            return None;
        }
    }
    if truthy(&report["numFailedTests"]) || truthy(&report["numFailedTestSuites"]) {
        reader.diagnostic("test-failed");
    }
    Some(())
}

struct XmlElement {
    tag: String,
    attrs: BTreeMap<String, String>,
    children: Vec<Self>,
}

impl XmlElement {
    fn read(start: &BytesStart<'_>, reader: &Reader<&[u8]>) -> Option<Self> {
        let tag = std::str::from_utf8(start.name().as_ref()).ok()?.to_owned();
        let attrs = start
            .attributes()
            .map(|attr| {
                let attr = attr.ok()?;
                let key = std::str::from_utf8(attr.key.as_ref()).ok()?.to_owned();
                let raw = reader.decoder().decode(&attr.value).ok()?;
                let normalized = raw.replace("\r\n", " ").replace(['\r', '\n', '\t'], " ");
                let value = quick_xml::escape::unescape(&normalized).ok()?.into_owned();
                Some((key, value))
            })
            .collect::<Option<_>>()?;
        Some(Self {
            tag,
            attrs,
            children: Vec::new(),
        })
    }

    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }
}

fn push_element(
    stack: &mut [XmlElement],
    root: &mut Option<XmlElement>,
    element: XmlElement,
) -> Option<()> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(element);
    } else if root.replace(element).is_some() {
        return None;
    }
    Some(())
}

fn xml_root(text: &str) -> Option<XmlElement> {
    let mut reader = Reader::from_str(text);
    let mut stack = Vec::new();
    let mut root = None;
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) => {
                if stack.len() >= 64 || stack.is_empty() && root.is_some() {
                    return None;
                }
                stack.push(XmlElement::read(&tag, &reader)?);
            }
            Event::Empty(tag) => {
                push_element(&mut stack, &mut root, XmlElement::read(&tag, &reader)?)?
            }
            Event::End(_) => {
                let element = stack.pop()?;
                push_element(&mut stack, &mut root, element)?;
            }
            Event::Text(text) => {
                let text = text.unescape().ok()?;
                if stack.is_empty() && !text.trim().is_empty() {
                    return None;
                }
            }
            Event::DocType(_) => return None,
            Event::Eof => return if stack.is_empty() { root } else { None },
            _ => {}
        }
    }
}

fn junit_counts(element: &XmlElement, cases: &[&XmlElement]) -> Option<()> {
    for (attr, marker) in [
        ("tests", None),
        ("errors", Some("error")),
        ("failures", Some("failure")),
        ("skipped", Some("skipped")),
    ] {
        if let Some(count) = element.attr(attr) {
            let actual = marker.map_or(cases.len(), |tag| {
                cases
                    .iter()
                    .filter(|case| case.children.iter().any(|child| child.tag == tag))
                    .count()
            });
            if !count.bytes().all(|byte| byte.is_ascii_digit())
                || count.parse::<usize>().ok()? != actual
            {
                return None;
            }
        }
    }
    Some(())
}

fn junit_contents<'a>(
    reader: &mut ReportReader<'_>,
    element: &'a XmlElement,
    wanted: &str,
) -> Option<Vec<&'a XmlElement>> {
    let mut children = Vec::new();
    for child in &element.children {
        match child.tag.as_str() {
            tag if tag == wanted => children.push(child),
            "error" | "failure" => reader.diagnostic("runner-global-error"),
            "properties" | "system-out" | "system-err" => {}
            _ => return None,
        }
    }
    Some(children)
}

fn is_pytest_setup_error(message: &str) -> bool {
    [
        "failed on setup",
        "failed on teardown",
        "collection failure",
    ]
    .iter()
    .any(|prefix| message.starts_with(prefix))
}

fn junit(reader: &mut ReportReader<'_>, text: &str) -> Option<()> {
    let report = xml_root(text)?;
    let suites = match report.tag.as_str() {
        "testsuite" => vec![&report],
        "testsuites" => junit_contents(reader, &report, "testsuite")?,
        _ => return None,
    };
    let mut all_cases = Vec::new();
    let mut global_failures = BTreeSet::new();
    for suite in suites {
        let vitest = reader.pytest_modules.is_none();
        let unhandled = vitest && suite.attr("name") == Some("vitest unhandled errors");
        if unhandled {
            reader.diagnostic("runner-global-error");
        }
        let cases = junit_contents(reader, suite, "testcase")?;
        if vitest && cases.is_empty() && !unhandled {
            if let Some(path) = reader.report_path(
                suite
                    .attr("file")
                    .filter(|path| !path.is_empty())
                    .or_else(|| suite.attr("name")),
            ) {
                reader.put(path, "skipped");
            } else {
                reader.diagnostic("empty-report-suite");
            }
        }
        all_cases.extend(cases.iter().copied());
        let mut verdicts = BTreeMap::<String, BTreeSet<&str>>::new();
        for case in &cases {
            let mut verdict = "passed";
            for child in &case.children {
                match child.tag.as_str() {
                    "failure" => verdict = "failed",
                    "error" => {
                        verdict = "failed";
                        if child.attr("message").is_some_and(is_pytest_setup_error) {
                            reader.diagnostic("runner-global-error");
                        }
                    }
                    "skipped" if verdict != "failed" => verdict = "skipped",
                    "skipped" | "properties" | "system-out" | "system-err" => {}
                    _ => return None,
                }
            }
            // Vitest omits a status marker for unfinished tasks and prints zero duration.
            if vitest && verdict == "passed" && case.attr("time") == Some("0") {
                verdict = "skipped";
            }
            let Some(path) = reader.case_path(case) else {
                if verdict == "failed" {
                    reader.diagnostic("runner-global-error");
                }
                continue;
            };
            case.attr("name")?;
            if let Some(seconds) = case
                .attr("time")
                .and_then(|time| time.trim().parse::<f64>().ok())
                && seconds.is_finite()
                && seconds >= 0.0
            {
                let duration = reader.report.durations.entry(path.clone()).or_default();
                let total = *duration + seconds;
                if total.is_finite() {
                    *duration = total;
                }
            }
            verdicts.entry(path).or_default().insert(verdict);
        }
        if unhandled {
            global_failures.extend(verdicts.into_keys());
        } else {
            if vitest && verdicts.len() > 1 {
                reader.diagnostic("invalid-report");
            }
            for (path, states) in verdicts {
                reader.put(path, outcome(&states));
            }
        }
        junit_counts(suite, &cases)?;
    }
    for path in global_failures {
        reader.report.outcomes.insert(path, "failed".into());
    }
    if report.tag == "testsuites" {
        junit_counts(&report, &all_cases)?;
    }
    Some(())
}

fn string_set(value: &Value) -> BTreeSet<&str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn report_root(value: &Value) -> Option<&Path> {
    let raw = value.as_str()?;
    let path = Path::new(raw);
    (path.is_absolute()
        && !raw.contains(['\0', '\\'])
        && !raw.starts_with("//")
        && !path.components().any(|part| part == Component::ParentDir))
    .then_some(path)
}

pub(crate) fn parse_reports(
    root: &Path,
    plan: &Value,
    report_format: &str,
    texts: &[String],
    receipt: Option<&Value>,
) -> ParsedReports {
    let root = match receipt.and_then(|receipt| receipt.get("report_root")) {
        Some(value) if report_format == "vitest-json" => {
            let Some(root) = report_root(value) else {
                return ParsedReports {
                    diagnostics: BTreeSet::from(["invalid-report-root"]),
                    ..ParsedReports::default()
                };
            };
            root
        }
        _ => root,
    };
    let package = Path::new(plan["package"].as_str().expect("validated package"));
    let known = string_set(&plan["collected"]);
    let is_pytest = plan["runner"] == "pytest";
    let mut reader = ReportReader {
        root,
        package,
        pytest_modules: is_pytest.then(|| pytest_modules(&known, package)),
        known,
        report: ParsedReports::default(),
    };
    let parse = match report_format {
        "junit" => junit,
        "vitest-json" if !is_pytest => vitest_json,
        _ => {
            reader.diagnostic("invalid-report-format");
            return reader.report;
        }
    };
    for text in texts {
        if parse(&mut reader, text).is_none() {
            reader.diagnostic("invalid-report");
        }
    }
    reader.report
}

struct ReceiptFields<'a> {
    active: bool,
    attempted: BTreeSet<&'a str>,
    exit_code: i64,
    digests: Vec<&'a str>,
    completed_day: &'a str,
}

fn attested_snapshot(receipt: &Value) -> bool {
    let Some(read_only) = receipt["read_only"].as_bool() else {
        return false;
    };
    ["snapshot_before", "snapshot_after"].iter().all(|field| {
        receipt
            .get(*field)
            .map_or(read_only, |value| value == &receipt["snapshot"])
    }) && receipt
        .get("dirty_before")
        .is_none_or(|dirty| dirty == false)
        && receipt
            .get("dirty_after")
            .map_or(read_only, |dirty| dirty == false)
}

fn receipt_fields(receipt: &Value) -> Option<ReceiptFields<'_>> {
    if receipt["schema"] != "v2"
        || !attested_snapshot(receipt)
        || receipt
            .get("report_root")
            .is_some_and(|value| report_root(value).is_none())
        || receipt["nonce"].as_str()?.trim().is_empty()
        || !["plan_id", "snapshot", "invocation"]
            .iter()
            .all(|key| receipt[key].is_string())
    {
        return None;
    }
    let active = match receipt["mode"].as_str()? {
        // Earlier v2 receipts used "selected" for an active execution.
        "active" | "selected" => true,
        "shadow" => false,
        _ => return None,
    };
    let paths = receipt["attempted"].as_array()?;
    let attempted = paths
        .iter()
        .map(Value::as_str)
        .collect::<Option<BTreeSet<_>>>()?;
    let digests = receipt["reports"]
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    if attempted.len() != paths.len()
        || digests.iter().copied().collect::<BTreeSet<_>>().len() != digests.len()
        || !digests.iter().all(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    {
        return None;
    }
    let completed_day = receipt["completed_day"].as_str()?;
    date_to_jdn(completed_day)?;
    Some(ReceiptFields {
        active,
        attempted,
        exit_code: receipt["exit_code"].as_i64()?,
        digests,
        completed_day,
    })
}

pub(crate) fn evaluate_outcomes<'a>(
    plan: &Value,
    parsed: &ParsedReports,
    receipt: Option<&'a Value>,
    current_snapshot: Option<&str>,
    report_digests: &[String],
    today: &str,
) -> RunAssessment<'a> {
    let mut diagnostics = parsed.diagnostics.clone();
    let mut completed_day = None;
    let mut active = false;
    if current_snapshot.filter(|snapshot| !snapshot.is_empty()) != plan["snapshot"].as_str() {
        diagnostics.insert("snapshot-mismatch");
    }
    match receipt {
        None => {
            diagnostics.insert("missing-receipt");
        }
        Some(receipt) => match receipt_fields(receipt) {
            None => {
                diagnostics.insert("invalid-receipt");
            }
            Some(fields) => {
                active = fields.active;
                completed_day = Some(fields.completed_day);
                if date_to_jdn(today).is_none() {
                    diagnostics.insert("invalid-cache-day");
                } else if fields.completed_day > today {
                    diagnostics.insert("receipt-future-completion");
                }
                for (key, diagnostic) in [
                    ("plan_id", "receipt-plan-mismatch"),
                    ("snapshot", "receipt-snapshot-mismatch"),
                    ("invocation", "receipt-invocation-mismatch"),
                ] {
                    if plan[key] == "" || receipt[key] != plan[key] {
                        diagnostics.insert(diagnostic);
                    }
                }
                let expected = string_set(if !active || plan["decision"] != "SELECTED" {
                    plan.get("inventory").unwrap_or(&plan["collected"])
                } else {
                    &plan["run"]
                });
                if fields.attempted != expected {
                    diagnostics.insert("receipt-attempted-mismatch");
                }
                if fields.digests != report_digests {
                    diagnostics.insert("receipt-report-mismatch");
                }
                if fields.exit_code != 0 {
                    diagnostics.insert("runner-nonzero");
                }
                let reported: BTreeSet<_> = parsed.outcomes.keys().map(String::as_str).collect();
                if !expected.is_subset(&reported) {
                    diagnostics.insert("reported-missing-files");
                }
                if !reported.is_subset(&expected) {
                    diagnostics.insert("reported-unexpected-files");
                }
            }
        },
    }

    let failed = parsed.outcomes.values().any(|outcome| outcome == "failed");
    if failed {
        diagnostics.insert("test-failed");
    }
    // A failed case in an otherwise valid zero-exit batch only invalidates its file.
    let can_record = diagnostics
        .iter()
        .all(|code| failed && matches!(*code, "test-failed" | "runner-report-unsuccessful"));
    // Only shadow runs execute cache hits to audit their recorded passes.
    let strict_ok = diagnostics.is_empty()
        && (active
            || string_set(&plan["skippable"]).iter().all(|path| {
                parsed
                    .outcomes
                    .get(*path)
                    .is_some_and(|outcome| outcome == "passed")
            }));
    if parsed
        .outcomes
        .values()
        .any(|outcome| matches!(outcome.as_str(), "skipped" | "partial"))
    {
        diagnostics.insert("test-incomplete");
    }
    let recordable = if can_record {
        parsed
            .outcomes
            .iter()
            .filter(|&(path, status)| {
                status == "passed" && plan["keys"].get(path.as_str()).is_some()
            })
            .map(|(path, _)| path.clone())
            .collect()
    } else {
        Vec::new()
    };
    RunAssessment {
        completed_day: completed_day.filter(|_| can_record),
        diagnostics: diagnostics.into_iter().map(str::to_owned).collect(),
        recordable,
        strict_ok,
        active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    fn with_overrides(base: &Value, overrides: &Value) -> Value {
        let mut value = base.as_object().expect("fixture base object").clone();
        if let Some(overrides) = overrides.as_object() {
            value.extend(overrides.clone());
        }
        Value::Object(value)
    }

    #[test]
    fn runner_evidence_matches_shared_fixture() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../meizel/test_graph/tests/runner_outcome_cases.json"
        ))
        .expect("load shared runner outcomes fixture");

        for (name, case) in fixture["cases"].as_object().expect("fixture cases") {
            let plan = with_overrides(&fixture["plan"], &case["plan"]);
            let texts: Vec<String> = case["reports"]
                .as_array()
                .expect("case report references")
                .iter()
                .map(|reference| &fixture["reports"][reference.as_str().expect("report name")])
                .map(|report| {
                    report
                        .as_str()
                        .map_or_else(|| report.to_string(), str::to_owned)
                })
                .collect();
            let digests: Vec<_> = texts
                .iter()
                .map(|text| format!("{:x}", Sha256::digest(text.as_bytes())))
                .collect();
            let receipt = if case.get("receipt").is_some_and(Value::is_null) {
                None
            } else {
                let mut receipt = with_overrides(
                    &with_overrides(&fixture["receipt"], &json!({"reports": digests})),
                    &case["receipt"],
                );
                if receipt["reports"] == "reversed" {
                    receipt["reports"] = json!(digests.iter().rev().collect::<Vec<_>>());
                }
                Some(receipt)
            };
            let snapshot = case
                .get("current_snapshot")
                .map_or(Some("tree"), Value::as_str);
            let parsed = parse_reports(
                Path::new("/checkout"),
                &plan,
                case["format"].as_str().expect("report format"),
                &texts,
                receipt.as_ref(),
            );
            let today = fixture["today"].as_str().expect("fixture UTC date");
            let assessment =
                evaluate_outcomes(&plan, &parsed, receipt.as_ref(), snapshot, &digests, today);
            let completed_day = receipt
                .as_ref()
                .and_then(|receipt| receipt["completed_day"].as_str())
                .filter(|_| {
                    case["valid_batch"]
                        .as_bool()
                        .unwrap_or_else(|| case["diagnostics"].as_array().unwrap().is_empty())
                });
            assert_eq!(
                assessment.completed_day, completed_day,
                "{name}: completed day"
            );
            assert_eq!(json!(parsed.outcomes), case["outcomes"], "{name}: outcomes");
            assert_eq!(
                json!(assessment.diagnostics),
                case["diagnostics"],
                "{name}: diagnostics"
            );
            assert_eq!(
                json!(assessment.recordable),
                case["recordable"],
                "{name}: recordable"
            );
            assert_eq!(
                json!(assessment.strict_ok),
                case["strict_ok"],
                "{name}: strict exit"
            );
        }
    }
}
