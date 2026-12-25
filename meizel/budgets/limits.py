# The effect shell of the two structure ceilings: it walks the checkout the file budget judges and
# reads every judged file, then asks `meizel.budgets.budget_plans` for the verdict. The ceilings,
# the exclusions, which paths and directories a target judges, what counts as a line or an entry and
# every word of the report are decided in that strict module.
# See meizel/docs/meizel.md.

from __future__ import annotations

import json
import posixpath
from collections.abc import Collection
from pathlib import Path

from meizel.budgets import budget_plans, directory_budget
from meizel.checkout import GitRepo, source_tree
from meizel.lint_common import python_files, read_utf8_text

__all__ = ["budget_files", "check", "check_report", "run_budgets_check"]


# The existing Python files of the file budget's scope: each target narrowed to the structure
# directories, walked level by level and never through a link into a directory the budget does not
# enter.
def budget_files(
    targets: list[Path], repo_root: Path, structure_dirs: tuple[str, ...]
) -> set[Path]:
    tree = source_tree(repo_root)
    selected = [
        chosen
        for target in targets
        for scope in (repo_root / name for name in structure_dirs)
        if (chosen := directory_budget.selected_under(target, scope, repo_root)) is not None
    ]
    return {
        path
        for path in python_files(tree, selected)
        if budget_plans.judged_path(path, repo_root, repo_root) is not None
        and not path.is_symlink()
    }


# Both ceilings' report for the given targets, read from one directory walk, one read per judged
# file and one Git listing of the tracked paths; a file that cannot be read keeps the shared lint
# contract of being skipped. Raises when Git cannot list the tree. The violations fail the run and
# the warnings do not; which files the band names is `changed`, the paths this run's comparison
# commit saw the change touch.
def check(
    targets: list[Path],
    directory_targets: list[Path],
    repo_root: Path,
    structure_dirs: tuple[str, ...],
    *,
    changed: Collection[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    tree = source_tree(repo_root)
    texts: dict[Path, str] = {}
    for path in sorted(budget_files(targets, repo_root, structure_dirs)):
        text = read_utf8_text(tree, path)
        if text is None:
            continue
        texts[path] = text
    children = budget_plans.tracked_children(GitRepo(repo_root).run_text("ls-files", "-z"))
    return budget_plans.ceiling_report(
        texts,
        repo_root,
        budget_plans.judged_directories(children, directory_targets, repo_root),
        changed,
    )


def _lexical_target(base: Path, raw: str) -> Path:
    # Keep symlinks lexical without reading process cwd (matching `code_structure.py::_budget_scopes`).
    joined = Path(raw) if Path(raw).is_absolute() else base / raw
    return Path(posixpath.normpath(joined.as_posix()))


# Structured JSON report for `meizel budgets check`: reuses `budget_files`, `tracked_children`,
# `judged_directories`, and `ceiling_report` so violations and warnings match `check` verbatim.
def check_report(
    base: Path,
    raw_paths: Collection[str],
    repo_root: Path,
    structure_dirs: tuple[str, ...],
    *,
    changed: Collection[str] = frozenset(),
) -> dict[str, object]:
    if raw_paths:
        selected = [_lexical_target(base, raw) for raw in raw_paths]
        targets, directory_targets = selected, selected
    else:
        targets = [repo_root / name for name in structure_dirs]
        directory_targets = [repo_root]
    tree = source_tree(repo_root)
    texts: dict[Path, str] = {}
    for path in sorted(budget_files(targets, repo_root, structure_dirs)):
        text = read_utf8_text(tree, path)
        if text is None:
            continue
        texts[path] = text
    children = budget_plans.tracked_children(GitRepo(repo_root).run_text("ls-files", "-z"))
    judged = budget_plans.judged_directories(children, directory_targets, repo_root)
    violations, warnings = budget_plans.ceiling_report(texts, repo_root, judged, changed)
    files = sorted(
        (
            {
                "lines": len(text.splitlines()),
                "path": path.relative_to(repo_root).as_posix()
                if path.is_relative_to(repo_root)
                else path.as_posix(),
            }
            for path, text in texts.items()
        ),
        key=lambda item: str(item["path"]),
    )
    return {
        "directory_ceiling": budget_plans.DIRECTORY_CEILING,
        "files": files,
        "hard_ceiling": budget_plans.HARD_CEILING,
        "ok": not violations,
        "structure_dirs": list(structure_dirs),
        "tracked_directories": dict(sorted(judged.items())),
        "violations": violations,
        "warnings": warnings,
    }


def run_budgets_check(
    base: Path,
    raw_paths: Collection[str],
    repo_root: Path,
    structure_dirs: tuple[str, ...],
    *,
    changed: Collection[str],
    as_json: bool,
) -> tuple[int, list[str]]:
    report = check_report(base, raw_paths, repo_root, structure_dirs, changed=changed)
    exit_code = 0 if report["ok"] else 1
    if as_json:
        return exit_code, [json.dumps(report, indent=2, sort_keys=True)]
    warnings = report["warnings"]
    violations = report["violations"]
    lines: list[str] = []
    if isinstance(warnings, list):
        lines.extend(item for item in warnings if isinstance(item, str))
    if isinstance(violations, list):
        lines.extend(item for item in violations if isinstance(item, str))
    return exit_code, lines
