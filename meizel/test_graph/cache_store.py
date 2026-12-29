from __future__ import annotations

import json
import re
from datetime import date

from meizel.source_text import is_mapping

__all__ = [
    "LEGACY_PASS_PREFIX",
    "PASS_PREFIX",
    "SCHEMA",
    "decode_pass",
    "encode_pass",
    "is_digest",
    "is_fresh",
    "pass_key",
    "pass_schema",
]

SCHEMA = "v2"
PASS_PREFIX = f"test-pass:{SCHEMA}:"
LEGACY_PASS_PREFIX = "test-pass:v1:"  # noqa: S105 - SQLite key namespace.
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def is_digest(value: str) -> bool:
    return _DIGEST.fullmatch(value) is not None


def pass_key(key: str) -> str:
    return f"{PASS_PREFIX}{key}"


def encode_pass(day: str, run: str) -> str:
    return json.dumps({"day": day, "run": run, "schema": SCHEMA}, separators=(",", ":"))


def decode_pass(value: str) -> dict[str, object] | None:
    try:
        decoded: object = json.loads(value)
    except (ValueError, RecursionError):
        return None
    return dict(decoded) if is_mapping(decoded) else None


def pass_schema(record: dict[str, object]) -> str | None:
    schema = record.get("schema", "v1")
    if schema == "v1":
        return "v1"
    return SCHEMA if schema == SCHEMA and isinstance(record.get("run"), str) else None


def is_fresh(value: str, today: str, ttl_days: int, *, schema: str = SCHEMA) -> bool:
    record = decode_pass(value)
    if record is None or pass_schema(record) != schema:
        return False
    day = record.get("day")
    if not isinstance(day, str) or not _DAY.fullmatch(day) or not _DAY.fullmatch(today):
        return False
    try:
        return (date.fromisoformat(today) - date.fromisoformat(day)).days <= ttl_days
    except ValueError:
        return False
