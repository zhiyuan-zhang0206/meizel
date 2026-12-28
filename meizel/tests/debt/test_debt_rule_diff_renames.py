# `debt diff` across a rename: the content moves, the measurement does not. Each interval here is a
# rule change, so the two measures are printed, and each test moves files the change already has to
# touch. A moved file is measured at the path the change gives it, from the bytes the reference had,
# so a rename is neither a rule change nor repayment of debt.

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from meizel.tests.synthetic import RepoFactory, commit, git, run, write


# `debt diff` with `meizel/` standing in for the checker's rule code: a host names what moves its
# checker with `--waive-if-changed`, and an edit there makes the interval a rule change.
def plain_diff(root: Path, on_growth: str = "fail") -> int:
    return run(
        root,
        "debt",
        "diff",
        "--against",
        "HEAD",
        "--on-growth",
        on_growth,
        "--waive-if-changed",
        ":(glob)meizel/**",
    )


# A record of one ambient read the file's own manifest declares, and rule code the change edits.
DECLARED = {
    "meizel.toml": '[roles]\napplication = ["app"]\ntooling = ["meizel"]\n',
    "app/__init__.py": "",
    "app/daemon.py": "import os\n\nvalue = os.environ['A']\n",
    "app/meizel.toml": '[debt.ambient-read]\n"daemon.py#environ os.environ" = 1\n',
    "meizel/rule.py": "RULE = 1\n",
}


# The interval is a rule change; the rename only changes where the same debt lives.
def test_a_moved_file_keeps_its_debt_out_of_the_content_column(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(DECLARED)
    commit(root)
    write(root, {"meizel/rule.py": "RULE = 2\n"})
    git(root, "mv", "app/daemon.py", "app/worker.py")
    assert run(root, "debt", "carry", "--base", "HEAD") == 0
    git(root, "add", "-A")
    assert "worker.py#environ os.environ" in (root / "app" / "meizel.toml").read_text()
    capsys.readouterr()
    assert plain_diff(root) == 0
    out = capsys.readouterr().out
    assert "no content growth" in out
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in out


DIRECTORY = {
    "meizel.toml": '[roles]\napplication = ["app"]\ntooling = ["meizel"]\n',
    "app/__init__.py": "",
    "app/inner/__init__.py": "",
    "app/inner/x.py": "import os\n\nVALUE = os.environ['A']\n",
    "app/inner/meizel.toml": '[debt.ambient-read]\n"x.py#environ os.environ" = 1\n',
    "meizel/rule.py": "RULE = 1\n",
}


def test_a_renamed_directory_takes_its_recorded_debt_along(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(DIRECTORY)
    commit(root)
    git(root, "mv", "app/inner", "app/moved")
    write(root, {"meizel/rule.py": "RULE = 2\n"})
    assert run(root, "debt", "carry", "--base", "HEAD") == 0
    git(root, "add", "-A")
    capsys.readouterr()
    assert plain_diff(root) == 0
    out = capsys.readouterr().out
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in out
    assert "no content growth" in out


SHORT_FILE = "import os\nVALUE = os.environ['A']\n"
REWRITTEN_SHORT_FILE = "import os\nRENAMED_VALUE = os.environ['B']\n"


@pytest.mark.parametrize(
    ("old", "new", "anchor"),
    [
        ("app", "moved", "app/sibling/anchor.py"),
        ("app/inner", "app/moved", "app/inner/anchor.py"),
    ],
)
def test_a_rewritten_file_follows_its_renamed_directory(
    old: str, new: str, anchor: str, make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo({**DIRECTORY, "app/inner/x.py": SHORT_FILE, anchor: "ANCHOR = 1\n"})
    commit(root)
    old_file = "app/inner/x.py"
    new_file = new + old_file[len(old) :]
    git(root, "mv", old, new)
    changes = {new_file: REWRITTEN_SHORT_FILE, "meizel/rule.py": "RULE = 2\n"}
    if old == "app":
        changes["meizel.toml"] = '[roles]\napplication = ["moved"]\ntooling = ["meizel"]\n'
        changes["moved/__init__.py"] = "PACKAGE = 1\n"
        changes["moved/inner/__init__.py"] = "SUBPACKAGE = 1\n"
    write(root, changes)
    pairs = renamed(root)
    assert (anchor, new + anchor[len(old) :]) in pairs
    assert all(source != old_file for source, _ in pairs)

    assert plain_diff(root) == 0
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in capsys.readouterr().out

    write(root, {new_file: REWRITTEN_SHORT_FILE + "OTHER = os.environ['C']\n"})
    assert run(root, "debt", "record", ".") == 0
    write(root, {})
    capsys.readouterr()
    assert plain_diff(root) == 1
    out = capsys.readouterr().out
    assert "x.py#environ os.environ (ambient-read) 2 recorded, 1 found" in out
    assert "meizel: rules +0 / content +1 / repaid -1 against HEAD" in out


@pytest.mark.parametrize("split_destination", [False, True], ids=["remaining-file", "split"])
def test_a_directory_without_a_unique_move_does_not_carry_rewritten_files(
    split_destination: bool, make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    other = "app/inner/other.py"
    root = make_repo(
        {
            **DIRECTORY,
            "app/inner/x.py": SHORT_FILE,
            "app/inner/anchor.py": "ANCHOR = 1\n",
            other: "OTHER = 1\n",
            "app/moved/__init__.py": "MOVED = 1\n",
            "app/elsewhere/__init__.py": "ELSEWHERE = 1\n",
        }
    )
    commit(root)
    git(root, "mv", "app/inner/anchor.py", "app/moved/anchor.py")
    if split_destination:
        git(root, "mv", other, "app/elsewhere/other.py")
    git(root, "rm", "app/inner/x.py", "app/inner/meizel.toml", "app/inner/__init__.py")
    write(root, {"app/moved/x.py": REWRITTEN_SHORT_FILE, "meizel/rule.py": "RULE = 2\n"})
    assert run(root, "debt", "record", ".") == 0
    write(root, {})
    assert ("app/inner/anchor.py", "app/moved/anchor.py") in renamed(root)
    assert all(source != "app/inner/x.py" for source, _ in renamed(root))
    capsys.readouterr()

    assert plain_diff(root) == 1
    assert "x.py#environ os.environ (ambient-read) 1 recorded, 0 found" in capsys.readouterr().out


@pytest.mark.parametrize("rename", [False, True], ids=["new-package", "renamed-package"])
def test_a_new_file_in_a_new_top_level_role_is_subject_to_the_content_gate(
    rename: bool, make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(DECLARED)
    commit(root)
    if rename:
        git(root, "mv", "app", "new")
    packages = '["new"]' if rename else '["app", "new"]'
    write(
        root,
        {
            "meizel.toml": f'[roles]\napplication = {packages}\ntooling = ["meizel"]\n',
            "new/new_file.py": "VALUE = 1\n",
        },
    )
    assert plain_diff(root) == 0
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in capsys.readouterr().out

    write(root, {"new/new_file.py": SHORT_FILE})
    assert run(root, "debt", "record", ".") == 0
    write(root, {})
    capsys.readouterr()
    assert plain_diff(root) == 1
    out = capsys.readouterr().out
    assert "new_file.py#environ os.environ (ambient-read) 1 recorded, 0 found" in out
    assert "meizel: rules +0 / content +1 / repaid +0 against HEAD" in out


EDGE = {
    "meizel.toml": '[roles]\napplication = ["app", "lib"]\ntooling = ["meizel"]\n',
    "lib/__init__.py": "",
    "lib/mod.py": "_hidden = 1\n",
    "lib/meizel.toml": 'exports = ["mod.py"]\n',
    "app/__init__.py": "",
    "app/x.py": "from lib.mod import _hidden\n\nVALUE = _hidden\n",
    "app/meizel.toml": 'exports = ["x.py"]\n',
    "meizel/rule.py": "RULE = 1\n",
}


def test_an_edge_debt_of_a_renamed_file_is_measured_where_the_change_puts_it(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(EDGE)
    assert run(root, "debt", "record", ".") == 0
    write(root, {})
    commit(root)
    git(root, "mv", "app/x.py", "app/y.py")
    write(root, {"app/meizel.toml": 'exports = ["y.py"]\n'})
    assert run(root, "debt", "carry", "--base", "HEAD") == 0
    write(root, {"meizel/rule.py": "RULE = 2\n"})
    capsys.readouterr()
    assert plain_diff(root) == 0
    out = capsys.readouterr().out
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in out


ROOTED = {
    "meizel.toml": '[roles]\napplication = ["app"]\ntooling = ["meizel"]\n',
    "app/__init__.py": "",
    "app/daemon.py": "import os\n\nVALUE = os.environ['A']\n",
    "app/meizel.toml": '[roots]\n"daemon.py" = { kinds = ["environ"], why = "the process entry" }\n',
    "meizel/rule.py": "RULE = 1\n",
}


def test_a_declaration_that_follows_a_rename_is_still_a_rule_change(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(ROOTED)
    commit(root)
    git(root, "mv", "app/daemon.py", "app/worker.py")
    write(
        root,
        {
            "app/meizel.toml": '[roots]\n"worker.py" = { kinds = ["environ"], why = "the process entry" }\n',
            "meizel/rule.py": "RULE = 2\n",
        },
    )
    git(root, "add", "-A")
    capsys.readouterr()
    assert plain_diff(root) == 0
    out = capsys.readouterr().out
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in out


# Git's own rename pair for a working tree that has one: the fixture below is only a boundary test
# while git still reads the move as a rename, and a test that silently stopped covering it would look
# green.
def renamed(root: Path) -> list[tuple[str, str]]:
    listing = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "diff", "-M", "--name-status", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    pairs: list[tuple[str, str]] = []
    for line in listing.splitlines():
        status, _, rest = line.partition("\t")
        if status.startswith("R"):
            old, _, new = rest.partition("\t")
            pairs.append((old, new))
    return pairs


def test_a_read_added_while_the_file_moves_is_content_growth(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(DECLARED)
    commit(root)
    write(root, {"meizel/rule.py": "RULE = 2\n"})
    git(root, "mv", "app/daemon.py", "app/worker.py")
    assert run(root, "debt", "carry", "--base", "HEAD") == 0
    write(
        root, {"app/worker.py": "import os\n\nvalue = os.environ['A']\nother = os.environ['B']\n"}
    )
    assert run(root, "debt", "record", ".") == 0
    write(root, {})
    capsys.readouterr()
    assert plain_diff(root) == 1
    out = capsys.readouterr().out
    assert "worker.py#environ os.environ (ambient-read) 2 recorded, 1 found" in out
    assert "meizel: rules +0 / content +1 / repaid -1 against HEAD" in out


# Most files live under an ancestor manifest, not one of their own: a rename into such a directory is
# still measured at the path the change gives it, against the manifest that owns it there.
NESTED = {
    "meizel.toml": '[roles]\napplication = ["app"]\ntooling = ["meizel"]\n',
    "app/__init__.py": "",
    "app/sub/keep.py": "",
    "app/x.py": "import os\n\nVALUE = os.environ['A']\n",
    "app/meizel.toml": '[debt.ambient-read]\n"x.py#environ os.environ" = 1\n',
    "meizel/rule.py": "RULE = 1\n",
}


def test_a_rename_into_a_directory_without_a_manifest_is_not_growth(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(NESTED)
    commit(root)
    git(root, "mv", "app/x.py", "app/sub/x.py")
    write(root, {"meizel/rule.py": "RULE = 2\n"})
    assert run(root, "debt", "carry", "--base", "HEAD") == 0
    git(root, "add", "-A")
    capsys.readouterr()
    assert plain_diff(root) == 0
    out = capsys.readouterr().out
    assert "meizel: rules +0 / content +0 / repaid +0 against HEAD" in out
