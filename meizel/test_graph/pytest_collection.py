"""Pytest filename and ini collection rules shared across checkout scopes."""

from __future__ import annotations

import configparser


def _is_test_basename(name: str) -> bool:
    return name != "conftest.py" and (name.startswith("test_") or name.endswith("_test.py"))


def _parse_pytest_ini_patterns(ini_text: str) -> tuple[str, ...] | None:
    parser = configparser.ConfigParser()
    try:
        parser.read_string(ini_text)
    except configparser.Error:
        return None
    if not parser.has_option("pytest", "testpaths"):
        return None
    raw = parser.get("pytest", "testpaths")
    entries = tuple(token.strip("/") for token in raw.split() if token.strip("/"))
    return entries or None


def _matches_ini_pattern(rel: str, pattern: str) -> bool:
    parts = rel.split("/")
    if pattern == "tests":
        return parts[0] == "tests"
    if pattern.endswith("/**/tests"):
        prefix = pattern.removesuffix("/**/tests")
        return (rel.startswith(f"{prefix}/") or parts[0] == prefix) and "tests" in parts[:-1]
    return rel == pattern or rel.startswith(f"{pattern}/")


def candidate_test_files(python_files: tuple[str, ...], excluded: tuple[str, ...]) -> list[str]:
    return [
        rel
        for rel in python_files
        if not rel.startswith(excluded) and _is_test_basename(rel.rpartition("/")[2])
    ]


def collectable_from_ini(candidates: list[str], ini_text: str) -> frozenset[str]:
    patterns = _parse_pytest_ini_patterns(ini_text)
    if patterns is None:
        return frozenset(candidates)
    return frozenset(
        rel for rel in candidates if any(_matches_ini_pattern(rel, pat) for pat in patterns)
    )
