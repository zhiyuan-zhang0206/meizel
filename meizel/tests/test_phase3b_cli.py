"""Tests for `policy show`, `budgets check`, `facts`, non-git `tests --lane`, and `--no-cache`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from meizel.entry import main
from meizel.tests.synthetic import RepoFactory


def _run(root: Path, *args: str) -> int:
    return main(["--repo", str(root), "--jobs", "1", *args])


def test_policy_show_absent_valid_and_malformed(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    empty_root = make_repo({"pkg/__init__.py": ""})
    (empty_root / "meizel.policy.toml").unlink(missing_ok=True)
    assert _run(empty_root, "policy", "show", "--json") == 0
    absent = json.loads(capsys.readouterr().out)
    assert absent["present"] is False
    assert absent["external"] == {}
    assert absent["sections"] == {}

    policy = (
        '[sections.sample-rule]\nallow = "reasons"\nitems = "names"\n\n'
        '[sample-rule.allow]\n"pkg/a.py" = "approved"\n\n'
        '[sample-rule]\nitems = ["alpha", "beta"]\n\n'
        '[ambient]\nsettings = ["pkg.load()"]\n'
    )
    (empty_root / "meizel.policy.toml").write_text(policy, encoding="utf-8")
    assert _run(empty_root, "policy", "show", "--json") == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["present"] is True
    assert shown["sections"] == {"sample-rule": {"allow": "reasons", "items": "names"}}
    assert shown["listed"]["sample-rule"]["allow"] == {"pkg/a.py": "approved"}
    assert shown["named"]["sample-rule"]["items"] == ["alpha", "beta"]
    assert shown["state_kinds"] == ["settings"]

    (empty_root / "meizel.policy.toml").write_text("[bogus]\n", encoding="utf-8")
    assert _run(empty_root, "policy", "show", "--json") == 2
    assert "unknown table" in capsys.readouterr().err


def test_budgets_check_reports_violations_warnings_and_tracked_counts(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "meizel.toml": '[roles]\napplication = ["pkg"]\n',
        "pkg/__init__.py": "",
        "pkg/big.py": "x = 1\n" * 1001,
        "pkg/near.py": "y = 1\n" * 950,
    }
    for i in range(20):
        files[f"docs/doc_{i:02d}.md"] = "note\n"
    root = make_repo(files)
    assert _run(root, "budgets", "check", "--changed", "pkg/near.py", "--json") == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["hard_ceiling"] == 1000
    assert payload["directory_ceiling"] == 20
    assert payload["tracked_directories"]["docs"] == 20
    assert payload["tracked_directories"]["pkg"] == 3
    assert any("pkg/big.py:1001" in msg for msg in payload["violations"])
    assert any("pkg/near.py" in msg for msg in payload["warnings"])


def test_facts_python_emits_resolved_imports_and_type_checking(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            "meizel.toml": '[roles]\napplication = ["pkg"]\n',
            "meizel.policy.toml": '[type-checking.files]\n"pkg/allowed.py" = "documented"\n',
            "pkg/__init__.py": "",
            "pkg/dep.py": "VALUE = 1\n",
            "pkg/app.py": (
                "from typing import TYPE_CHECKING\n"
                "from pkg.dep import VALUE\n"
                "if TYPE_CHECKING:\n"
                "    pass\n"
            ),
            "pkg/allowed.py": "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    pass\n",
        }
    )
    assert _run(root, "facts", "--lang", "python", "--json") == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["lang"] == "python"
    assert any(
        f["src"] == "pkg/app.py" and f["dst"] == "pkg/dep.py" and f["kind"] == "import"
        for f in payload["facts"]
    )
    tc = {(row["path"], row["line"]): row["allowed"] for row in payload["type_checking"]}
    assert tc == {("pkg/app.py", 3): False, ("pkg/allowed.py", 2): True}

    assert _run(root, "--no-cache", "facts", "--lang", "python", "--json", "pkg/app.py") == 0
    narrowed = json.loads(capsys.readouterr().out)
    assert narrowed["files"] == ["pkg/app.py"]

    (root / "meizel.policy.toml").write_text("[invalid-section]\n", encoding="utf-8")
    assert _run(root, "facts", "--lang", "python", "--json") == 2
    assert "unknown table" in capsys.readouterr().err


def test_non_git_tests_lane_works_outside_and_inside_parent_repo(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outside = tmp_path / "plain_outside"
    (outside / "tests").mkdir(parents=True)
    (outside / "tests/test_plain.py").write_text("def test_ok() -> None:\n    assert True\n")
    assert _run(outside, "tests", "--lane", "static", "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"count": 1, "lane": "static", "tests": ["tests/test_plain.py"]}

    parent = make_repo({"README.md": "root\n"})
    nested = parent / "nested_non_git"
    (nested / "tests").mkdir(parents=True)
    (nested / "tests/test_nested.py").write_text("def test_ok() -> None:\n    assert True\n")
    assert _run(nested, "tests", "--lane", "static", "--json") == 0
    nested_out = json.loads(capsys.readouterr().out)
    assert nested_out == {"count": 1, "lane": "static", "tests": ["tests/test_nested.py"]}


def test_budgets_check_detects_missing_git_tracked_listing(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo({"meizel.toml": '[roles]\napplication = ["pkg"]\n', "pkg/__init__.py": ""})
    (root / "meizel.policy.toml").unlink(missing_ok=True)
    assert _run(tmp_path / "not_a_repo", "budgets", "check", "--json") == 2
    assert _run(root, "policy", "show", "--json") == 0
    assert json.loads(capsys.readouterr().out)["present"] is False
