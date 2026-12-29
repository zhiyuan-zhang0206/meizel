"""The JSON fixture also checks the native runner result contract."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePath

import pytest

from meizel.test_graph.runner_outcomes import evaluate_outcomes, parse_reports

_FIXTURE = json.loads(
    (Path(__file__).parents[0] / "runner_outcome_cases.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("name", _FIXTURE["cases"])
def test_runner_evidence(name: str) -> None:
    case = _FIXTURE["cases"][name]
    plan = _FIXTURE["plan"] | case.get("plan", {})
    reports = [_FIXTURE["reports"][reference] for reference in case["reports"]]
    texts = [report if isinstance(report, str) else json.dumps(report) for report in reports]
    digests = [hashlib.sha256(text.encode()).hexdigest() for text in texts]
    fields = case.get("receipt", {})
    receipt = None if fields is None else _FIXTURE["receipt"] | {"reports": digests} | fields
    if receipt is not None and receipt["reports"] == "reversed":
        receipt["reports"] = list(reversed(digests))

    parsed = parse_reports(PurePath("/checkout"), plan, case["format"], texts, receipt)
    assessment = evaluate_outcomes(
        plan, parsed, receipt, case.get("current_snapshot", "tree"), digests, _FIXTURE["today"]
    )
    assert parsed.outcomes == case["outcomes"]
    assert assessment.diagnostics == tuple(case["diagnostics"])
    assert assessment.recordable == tuple(case["recordable"])
    assert assessment.strict_ok == case["strict_ok"]
    completed_day = (
        receipt["completed_day"]
        if receipt is not None and case.get("valid_batch", not case["diagnostics"])
        else None
    )
    assert assessment.completed_day == completed_day
