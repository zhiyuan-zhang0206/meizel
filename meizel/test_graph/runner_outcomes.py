"""Validate runner evidence and determine which files earned reusable passes."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import PurePath
from xml.etree import ElementTree

from meizel.source_text import is_mapping, is_object_list
from meizel.test_graph.cache_key import is_digest
from meizel.test_graph.cache_store import parse_utc_day

_INCOMPLETE = frozenset({"skipped", "pending", "todo", "disabled"})
_STATUS = _INCOMPLETE | {"passed", "failed"}


@dataclass(frozen=True, slots=True)
class ParsedReports:
    outcomes: dict[str, str]
    diagnostics: tuple[str, ...] = ()
    durations: dict[str, float] = field(default_factory=dict[str, float])


@dataclass(frozen=True, slots=True)
class RunAssessment:
    diagnostics: tuple[str, ...]
    recordable: tuple[str, ...]
    strict_ok: bool
    completed_day: str | None
    active: bool


def _outcome(verdicts: set[str]) -> str:
    if "failed" in verdicts:
        return "failed"
    if "partial" in verdicts:
        return "partial"
    if "passed" in verdicts:
        return "passed" if len(verdicts) == 1 else "partial"
    return "skipped"


@dataclass(frozen=True, slots=True)
class _ReportReader:
    root: PurePath
    package: PurePath
    known: set[str]
    pytest_modules: dict[str, set[str]] | None
    outcomes: dict[str, str] = field(default_factory=dict[str, str])
    diagnostics: set[str] = field(default_factory=set[str])
    durations: dict[str, float] = field(default_factory=dict[str, float])

    def put(self, path: str, outcome: str) -> None:
        if path in self.outcomes:
            if self.pytest_modules is None:
                self.diagnostics.add("duplicate-report-file")
            outcome = _outcome({outcome, self.outcomes[path]})
        self.outcomes[path] = outcome

    def report_path(self, raw: str | None) -> str | None:
        if not raw:
            self.diagnostics.add("unmapped-report-file")
            return None
        path = PurePath(raw)
        # Evidence must name the tracked path directly. In particular, a symlink
        # followed by '..' cannot be safely simplified to a tracked path.
        if "\0" in raw or "\\" in raw or raw.startswith("//") or ".." in path.parts:
            self.diagnostics.add("outside-report-file")
            return None
        candidates: set[str] = set()
        for base in {self.root, self.root / self.package}:
            try:
                candidates.add((base / path).relative_to(self.root).as_posix())
            except ValueError:
                continue
        matches = candidates & self.known
        if len(matches) == 1:
            return next(iter(matches))
        if matches:
            self.diagnostics.add("ambiguous-report-file")
        elif candidates:
            self.diagnostics.add("reported-unexpected-files")
        else:
            self.diagnostics.add("outside-report-file")
        return None

    def case_path(self, case: ElementTree.Element) -> str | None:
        if self.pytest_modules is None:
            return self.report_path(case.get("file"))
        candidates: set[str] = set()
        classname = case.get("classname") or ""
        prefix = classname
        # Dotted filenames and nested classes can make several prefixes valid.
        # The original pytest file attribute, when present, resolves that ambiguity.
        while prefix:
            candidates.update(self.pytest_modules.get(prefix, ()))
            prefix = prefix.rpartition(".")[0]
        if "file" in case.attrib:
            path = self.report_path(case.get("file"))
            if path is not None and candidates and path not in candidates:
                self.diagnostics.add("ambiguous-report-file")
                return None
            return path
        if not classname:
            return self.report_path(case.get("name"))
        if len(candidates) == 1:
            return next(iter(candidates))
        self.diagnostics.add("ambiguous-report-file" if candidates else "unmapped-report-file")
        return None


def _pytest_modules(known: set[str], package: PurePath) -> dict[str, set[str]]:
    modules: dict[str, set[str]] = {}
    for test in known:
        path = PurePath(test)
        for prefix in {PurePath(), package}:
            if path.is_relative_to(prefix):
                module = path.relative_to(prefix).as_posix().removesuffix(".py").replace("/", ".")
                modules.setdefault(module, set()).add(test)
    return modules


def _invalid_json_constant(constant: str) -> None:
    raise ValueError(f"Invalid JSON constant {constant}")


def _vitest_json(reader: _ReportReader, text: str) -> None:
    report = json.loads(text, parse_constant=_invalid_json_constant)
    if (
        not isinstance(report, dict)
        or not isinstance(report.get("success"), bool)
        or not isinstance(report.get("testResults"), list)
    ):
        raise TypeError("Invalid Vitest report structure")
    if not report["success"]:
        reader.diagnostics.add("runner-report-unsuccessful")
    if any(report.get(field) for field in ("numRuntimeErrorTestSuites", "wasInterrupted")):
        reader.diagnostics.add("runner-global-error")

    counted = {"numTotalTests": 0, "numPassedTests": 0, "numFailedTests": 0}
    for suite in report["testResults"]:
        if not isinstance(suite, dict):
            raise TypeError("Invalid Vitest suite")
        name, status, assertions = (
            suite.get("name"),
            suite.get("status"),
            suite.get("assertionResults"),
        )
        if (
            not isinstance(name, str)
            or not isinstance(status, str)
            or status not in _STATUS
            or not isinstance(assertions, list)
        ):
            raise ValueError("Invalid Vitest suite")
        verdicts = {"skipped"} if status in _INCOMPLETE else set()
        for assertion in assertions:
            verdict = assertion.get("status") if isinstance(assertion, dict) else None
            if not isinstance(verdict, str) or verdict not in _STATUS:
                raise ValueError("Invalid Vitest assertion")
            if (case_name := assertion.get("fullName")) is not None and not isinstance(
                case_name, str
            ):
                raise ValueError("Invalid Vitest assertion name")
            counted["numTotalTests"] += 1
            if verdict == "passed":
                counted["numPassedTests"] += 1
            if verdict == "failed":
                counted["numFailedTests"] += 1
            if assertion.get("failureMessages"):
                verdict = "failed"
            verdicts.add("skipped" if verdict in _INCOMPLETE else verdict)
        # Vitest reports file-level setup and teardown exceptions separately
        # from failures attached to individual assertions.
        if suite.get("message") or (status == "failed" and "failed" not in verdicts):
            reader.diagnostics.add("runner-global-error")
        if status == "failed" or suite.get("message"):
            verdicts.add("failed")
        if (path := reader.report_path(name)) is not None:
            reader.put(path, _outcome(verdicts))
    if any(
        field in report and (type(report[field]) is not int or report[field] != count)
        for field, count in counted.items()
    ):
        raise ValueError("Inconsistent Vitest assertion counts")
    if report.get("numFailedTests") or report.get("numFailedTestSuites"):
        reader.diagnostics.add("test-failed")


def _junit_counts(element: ElementTree.Element, cases: list[ElementTree.Element]) -> None:
    for attr, marker in (
        ("tests", None),
        ("errors", "error"),
        ("failures", "failure"),
        ("skipped", "skipped"),
    ):
        if attr not in element.attrib:
            continue
        count = element.attrib[attr]
        actual = (
            len(cases) if marker is None else sum(case.find(marker) is not None for case in cases)
        )
        if not count.isascii() or not count.isdecimal() or int(count) != actual:
            raise ValueError("Inconsistent JUnit case counts")


def _junit_contents(
    reader: _ReportReader, element: ElementTree.Element, wanted: str
) -> list[ElementTree.Element]:
    children: list[ElementTree.Element] = []
    for child in element:
        if child.tag == wanted:
            children.append(child)
        elif child.tag in {"error", "failure"}:
            reader.diagnostics.add("runner-global-error")
        elif child.tag not in {"properties", "system-out", "system-err"}:
            raise ValueError("Invalid JUnit report contents")
    return children


def _junit_case_verdict(case: ElementTree.Element, *, vitest: bool) -> str:
    tags = {child.tag for child in case}
    if tags - {"failure", "error", "skipped", "properties", "system-out", "system-err"}:
        raise ValueError("Invalid JUnit testcase contents")
    if tags & {"failure", "error"}:
        return "failed"
    # Vitest omits a status marker for unfinished tasks and prints zero duration.
    if "skipped" in tags or (vitest and case.get("time") == "0"):
        return "skipped"
    return "passed"


def _add_case_duration(reader: _ReportReader, path: str, text: str) -> None:
    try:
        seconds = float(text)
    except ValueError:
        return
    total = reader.durations.get(path, 0.0) + seconds
    if math.isfinite(seconds) and seconds >= 0 and math.isfinite(total):
        reader.durations[path] = total


def _junit(reader: _ReportReader, text: str) -> None:
    if "<!DOCTYPE" in text:
        raise ValueError("Unsupported JUnit document type")
    report = ElementTree.fromstring(text)  # noqa: S314
    if report.tag == "testsuite":
        suites = [report]
    elif report.tag == "testsuites":
        suites = _junit_contents(reader, report, "testsuite")
    else:
        raise ValueError("Invalid JUnit report root")

    all_cases: list[ElementTree.Element] = []
    global_failures: set[str] = set()
    for suite in suites:
        vitest = reader.pytest_modules is None
        unhandled = vitest and suite.get("name") == "vitest unhandled errors"
        if unhandled:
            reader.diagnostics.add("runner-global-error")
        cases = _junit_contents(reader, suite, "testcase")
        if vitest and not cases and not unhandled:
            if (
                empty_path := reader.report_path(suite.get("file") or suite.get("name"))
            ) is not None:
                reader.put(empty_path, "skipped")
            else:
                reader.diagnostics.add("empty-report-suite")
        all_cases.extend(cases)
        verdicts: dict[str, set[str]] = {}
        for case in cases:
            verdict = _junit_case_verdict(case, vitest=vitest)
            error = case.find("error")
            if error is not None and (error.get("message") or "").startswith(
                ("failed on setup", "failed on teardown", "collection failure")
            ):
                reader.diagnostics.add("runner-global-error")
            if (path := reader.case_path(case)) is None:
                if verdict == "failed":
                    reader.diagnostics.add("runner-global-error")
                continue
            if case.get("name") is None:
                raise ValueError("Invalid JUnit testcase name")
            _add_case_duration(reader, path, case.get("time", "0"))
            verdicts.setdefault(path, set()).add(verdict)
        if unhandled:
            global_failures.update(verdicts)
        else:
            if vitest and len(verdicts) > 1:
                reader.diagnostics.add("invalid-report")
            for path, states in verdicts.items():
                reader.put(path, _outcome(states))
        _junit_counts(suite, cases)
    reader.outcomes.update(dict.fromkeys(global_failures, "failed"))
    if report.tag == "testsuites":
        _junit_counts(report, all_cases)


def _planned_paths(plan: Mapping[str, object], field: str) -> set[str]:
    paths = plan[field]
    if not is_object_list(paths):
        raise TypeError(f"Invalid v2 plan field: {field}")
    return {path for path in paths if isinstance(path, str)}


def _report_root(value: object) -> PurePath | None:
    if not isinstance(value, str) or "\0" in value or "\\" in value or value.startswith("//"):
        return None
    path = PurePath(value)
    return path if path.is_absolute() and ".." not in path.parts else None


def parse_reports(
    root: PurePath,
    plan: Mapping[str, object],
    report_format: str,
    texts: Sequence[str],
    receipt: object = None,
) -> ParsedReports:
    """Interpret the reported files of one validated v2 plan."""
    package_name = plan["package"]
    if not isinstance(package_name, str):
        raise TypeError("Invalid v2 plan package")
    package = PurePath(package_name)
    if report_format == "vitest-json" and isinstance(receipt, dict) and "report_root" in receipt:
        if (source_root := _report_root(receipt["report_root"])) is not None:
            root = source_root
        else:
            return ParsedReports({}, ("invalid-report-root",))
    known = _planned_paths(plan, "collected")
    is_pytest = plan["runner"] == "pytest"
    reader = _ReportReader(
        root, package, known, _pytest_modules(known, package) if is_pytest else None
    )
    if report_format == "junit":
        parse = _junit
    elif report_format == "vitest-json" and not is_pytest:
        parse = _vitest_json
    else:
        return ParsedReports({}, ("invalid-report-format",))
    for text in texts:
        try:
            parse(reader, text)
        except (TypeError, ValueError, RecursionError, ElementTree.ParseError):
            reader.diagnostics.add("invalid-report")
    return ParsedReports(
        dict(sorted(reader.outcomes.items())), tuple(sorted(reader.diagnostics)), reader.durations
    )


@dataclass(frozen=True, slots=True)
class _ReceiptFields:
    active: bool
    attempted: set[str]
    exit_code: int
    digests: list[str]
    completed_day: date


def _attested_snapshot(receipt: Mapping[str, object]) -> bool:
    read_only = receipt.get("read_only")
    if read_only is not True and read_only is not False:
        return False
    snapshot = receipt.get("snapshot")
    return (
        all(
            receipt.get(field, snapshot if read_only else None) == snapshot
            for field in ("snapshot_before", "snapshot_after")
        )
        and receipt.get("dirty_before", False) is False
        and receipt.get("dirty_after", not read_only) is False
    )


def _receipt_fields(receipt: object) -> _ReceiptFields | None:
    if not isinstance(receipt, dict):
        return None
    mode, attempted, code, digests = (
        receipt.get("mode"),
        receipt.get("attempted"),
        receipt.get("exit_code"),
        receipt.get("reports"),
    )
    nonce = receipt.get("nonce")
    completed_day = parse_utc_day(receipt.get("completed_day"))
    if (
        receipt.get("schema") != "v2"
        or not isinstance(nonce, str)
        or not nonce.strip()
        or not _attested_snapshot(receipt)
        or ("report_root" in receipt and _report_root(receipt["report_root"]) is None)
        or completed_day is None
        or mode not in ("active", "selected", "shadow")
        or not all(
            isinstance(receipt.get(key), str) for key in ("plan_id", "snapshot", "invocation")
        )
        or not isinstance(attempted, list)
        or not all(isinstance(path, str) for path in attempted)
        or len(set(attempted)) != len(attempted)
        or type(code) is not int
        or not -(2**63) <= code < 2**63
        or not isinstance(digests, list)
        or not all(isinstance(digest, str) and is_digest(digest) for digest in digests)
        or len(set(digests)) != len(digests)
    ):
        return None
    # Earlier v2 receipts used "selected" for an active execution.
    return _ReceiptFields(mode != "shadow", set(attempted), code, digests, completed_day)


def evaluate_outcomes(
    plan: Mapping[str, object],
    parsed: ParsedReports,
    receipt: object,
    current_snapshot: str | None,
    report_digests: Sequence[str],
    today: str,
) -> RunAssessment:
    """Verify the files the runner was required to execute."""
    diagnostics = set(parsed.diagnostics)
    completed_day = None
    active = False
    if not current_snapshot or plan["snapshot"] != current_snapshot:
        diagnostics.add("snapshot-mismatch")
    if receipt is None:
        diagnostics.add("missing-receipt")
    elif not isinstance(receipt, dict) or (fields := _receipt_fields(receipt)) is None:
        diagnostics.add("invalid-receipt")
    else:
        active = fields.active
        completed_day = fields.completed_day.isoformat()
        as_of = parse_utc_day(today)
        if as_of is None:
            diagnostics.add("invalid-cache-day")
        elif fields.completed_day > as_of:
            diagnostics.add("receipt-future-completion")
        for key, diagnostic in (
            ("plan_id", "receipt-plan-mismatch"),
            ("snapshot", "receipt-snapshot-mismatch"),
            ("invocation", "receipt-invocation-mismatch"),
        ):
            if not plan[key] or receipt[key] != plan[key]:
                diagnostics.add(diagnostic)
        expected = _planned_paths(
            plan,
            ("inventory" if "inventory" in plan else "collected")
            if not active or plan["decision"] != "SELECTED"
            else "run",
        )
        if fields.attempted != expected:
            diagnostics.add("receipt-attempted-mismatch")
        if fields.digests != list(report_digests):
            diagnostics.add("receipt-report-mismatch")
        if fields.exit_code != 0:
            diagnostics.add("runner-nonzero")
        if expected - parsed.outcomes.keys():
            diagnostics.add("reported-missing-files")
        if parsed.outcomes.keys() - expected:
            diagnostics.add("reported-unexpected-files")

    failed = "failed" in parsed.outcomes.values()
    if failed:
        diagnostics.add("test-failed")
    # A failed case can coexist with an otherwise valid batch (for example, a
    # runner configured to return zero). Only that file loses its pass.
    informational = {"test-failed", "runner-report-unsuccessful"} if failed else set()
    can_record = not (diagnostics - informational)
    # Only shadow runs execute cache hits to audit their recorded passes.
    strict_ok = not diagnostics and (
        active
        or all(parsed.outcomes.get(path) == "passed" for path in _planned_paths(plan, "skippable"))
    )
    if any(outcome in {"skipped", "partial"} for outcome in parsed.outcomes.values()):
        diagnostics.add("test-incomplete")
    keys = plan["keys"]
    if not is_mapping(keys):
        raise TypeError("Invalid v2 plan keys")
    recordable = (
        tuple(
            sorted(
                path
                for path, status in parsed.outcomes.items()
                if status == "passed" and path in keys
            )
        )
        if can_record
        else ()
    )
    return RunAssessment(
        tuple(sorted(diagnostics)),
        recordable,
        strict_ok,
        completed_day if can_record else None,
        active,
    )
