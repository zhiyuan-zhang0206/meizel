from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

from meizel.allowances import Policy
from meizel.checkout import GitRepo
from meizel.graph.universe import Universe
from meizel.language.typescript import dependencies


def test_dependency_scan_reuses_persisted_facts_and_invalidates_inputs(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S603 - fixed fixture command
    paths = ("a.ts", "b.ts", "src.ts")
    config = root / "tsconfig.json"
    config.write_text(
        '{"compilerOptions":{"baseUrl":".","paths":{"@value":["./a.ts"]}}}', encoding="utf-8"
    )
    for path in paths:
        text = (
            'import {value as loaded} from "@value"; export {loaded};'
            if path == "src.ts"
            else "export const value = 1"
        )
        (root / path).write_text(text, encoding="utf-8")

    repo = GitRepo(root)

    def stored_sources() -> dict[str, str]:
        return repo.cache_items("tsraw:py:v1:")

    def scan(*, include_tests: bool = True, use_cache: bool = True, supplied_digest: bool = False):
        # A fresh repository handle prevents the warm path from using any in-process memo.
        universe = Universe(GitRepo(root), [*paths, "tsconfig.json"])
        digests = (
            {
                p: f"raw:{hashlib.sha256((root / p).read_bytes()).hexdigest()}:0"
                for p in universe.files
            }
            if supplied_digest
            else None
        )
        return dependencies.scan_dependencies(
            universe, paths, Policy(), include_tests, digests=digests, use_cache=use_cache
        )

    first = scan()
    assert first.sources["src.ts"].imports[0].targets == ("a.ts",)
    initial_sources = stored_sources()
    assert len(initial_sources) == len(paths)
    initial_scans = repo.cache_items("tsdeps:py:v1:")
    assert len(initial_scans) == 1
    assert scan(supplied_digest=True) == first
    assert scan(use_cache=False) == first
    assert repo.cache_items("tsdeps:py:v1:") == initial_scans
    assert stored_sources() == initial_sources

    config.write_text(
        '{"compilerOptions":{"baseUrl":".","paths":{"@value":["./b.ts"]}}}', encoding="utf-8"
    )
    changed = scan()
    assert changed.sources["src.ts"].imports[0].targets == ("b.ts",)
    assert stored_sources() == initial_sources

    assert scan(include_tests=False).runner_facts == {}
    before_edit = stored_sources()
    assert len(before_edit) == 2 * len(paths)
    (root / "src.ts").write_text('import {value} from "./a"; export {value};', encoding="utf-8")
    assert scan().sources["src.ts"].imports[0].targets == ("a.ts",)
    after_edit = stored_sources()
    assert len(after_edit) == len(before_edit) + 1
    assert before_edit.items() <= after_edit.items()


def test_other_sources_can_change_the_binding_of_an_unchanged_importer(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S603 - fixed fixture command
    paths = ("a.ts", "globals.ts", "src.ts")
    (root / "a.ts").write_text("export const value = 1;", encoding="utf-8")
    (root / "globals.ts").write_text("const unrelated = 1;", encoding="utf-8")
    (root / "src.ts").write_text('export const value = require("./a");', encoding="utf-8")

    def scan():
        return dependencies.scan_dependencies(Universe(GitRepo(root), list(paths)), paths, Policy())

    assert scan().sources["src.ts"].imports[0].targets == ("a.ts",)
    (root / "globals.ts").write_text(
        "function require(path: string) { return path; }", encoding="utf-8"
    )
    assert scan().sources["src.ts"].imports == ()
