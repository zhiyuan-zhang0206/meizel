"""Host evidence used to exercise the test-cache CLI without executing fixture code."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path


def plan_evidence(
    directory: Path,
    runner: str,
    package: str,
    config: str | None,
    files: list[str],
    lockfiles: list[str],
) -> list[str]:
    inventory = directory / f"{runner}-inventory.json"
    execution = directory / f"{runner}-execution.json"
    profile = {
        "schema": "v2",
        "runner": runner,
        "package": package,
        "config": config,
        "profile": "fixture",
    }
    inventory.write_text(json.dumps({**profile, "files": sorted(files)}), encoding="utf-8")
    runtime = (
        {"python": "3.12.15", "pytest": "9.0.1"}
        if runner == "pytest"
        else {"node": "24.0.0", "vitest": "5.0.0", "vite": "8.0.0"}
    )
    execution.write_text(
        json.dumps(
            {
                **profile,
                "runtime": runtime,
                "platform": "linux",
                "architecture": "x86_64",
                "dependency_identity": "frozen-fixture",
                "lockfiles": sorted(lockfiles),
                "isolated": True,
                "deterministic": True,
                "environment": {},
            }
        ),
        encoding="utf-8",
    )
    return ["--inventory", str(inventory), "--execution", str(execution)]


def write_receipt(
    path: Path,
    plan: dict,
    reports: list[Path],
    *,
    mode: str = "selected",
    exit_code: int = 0,
    completed_day: str | None = None,
) -> Path:
    path.write_text(
        json.dumps(
            {
                "schema": "v2",
                "plan_id": plan["plan_id"],
                "snapshot": plan["snapshot"],
                "invocation": plan["invocation"],
                "nonce": "fixture-invocation",
                "completed_day": (
                    datetime.now(UTC).date().isoformat() if completed_day is None else completed_day
                ),
                "read_only": True,
                "mode": mode,
                "attempted": plan["run"] if mode == "selected" else plan["collected"],
                "exit_code": exit_code,
                "reports": [hashlib.sha256(report.read_bytes()).hexdigest() for report in reports],
            }
        ),
        encoding="utf-8",
    )
    return path
