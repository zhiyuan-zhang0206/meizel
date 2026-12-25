"""Export resolved per-file language facts and `TYPE_CHECKING` sites for CLI JSON output."""

from __future__ import annotations

from collections.abc import Sequence

from meizel.allowances import Policy
from meizel.graph.model import MeizelError, Sources
from meizel.graph.universe import Universe
from meizel.language.python import (
    PYTHON,
    type_checking_in_scope,
    type_checking_lines,
    type_checking_violations,
)

__all__ = ["facts_report"]


def _within_any(path: str, targets: Sequence[str]) -> bool:
    return any(not t or path == t or path.startswith(f"{t}/") for t in targets)


def facts_report(
    universe: Universe,
    lang: str,
    targets: Sequence[str],
    *,
    policy: Policy,
    type_checking_packages: tuple[str, ...],
    jobs: int | None = None,
) -> dict[str, object]:
    if lang != "python":
        raise MeizelError(f"unsupported facts language: {lang!r} (expected 'python')")
    candidates = PYTHON.candidates(universe)
    selected = sorted(p for p in candidates if not targets or _within_any(p, targets))
    scans = PYTHON.scan(universe, selected, Sources(), jobs, policy) if selected else {}
    allowed = frozenset(policy.reasons("type-checking", "files"))
    facts_rows: list[tuple[str, int, str, str, tuple[str, ...], str]] = []
    tc_rows: list[tuple[str, int, str, bool]] = []
    for path in selected:
        scan = scans[path]
        for fact in scan.facts:
            facts_rows.append(
                (fact.src, fact.line, fact.kind.value, fact.dst, tuple(fact.names), fact.detail)
            )
        if type_checking_in_scope(path, type_checking_packages):
            for line, message in type_checking_violations(
                type_checking_lines(scan), path, frozenset(), type_checking_packages
            ):
                tc_rows.append((path, line, message, path in allowed))
    facts_rows.sort()
    tc_rows.sort()
    return {
        "facts": [
            {
                "detail": detail,
                "dst": dst,
                "kind": kind,
                "line": line,
                "names": list(names),
                "src": src,
            }
            for src, line, kind, dst, names, detail in facts_rows
        ],
        "files": selected,
        "lang": lang,
        "type_checking": [
            {"allowed": is_allowed, "line": line, "message": message, "path": path}
            for path, line, message, is_allowed in tc_rows
        ],
        "type_checking_allowed": sorted(allowed),
        "type_checking_packages": sorted(type_checking_packages),
    }
