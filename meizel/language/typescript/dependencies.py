"""Untyped module specifiers and resolved snapshot inputs from the compiler."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from meizel.allowances import Policy
from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe
from meizel.language.typescript.compiler import dependency_batch
from meizel.source_text import is_mapping, is_object_list
from meizel.test_graph.dependencies import (
    CompilerProject,
    ModuleImport,
    SourceDependencies,
    TypeScriptDependencies,
    is_project,
)


def _strings(raw: object) -> tuple[str, ...]:
    if not is_object_list(raw) or not all(isinstance(item, str) for item in raw):
        raise MeizelError("invalid TypeScript dependency paths")
    return tuple(item for item in raw if isinstance(item, str))


def _table(raw: object) -> Mapping[str, object]:
    if not is_mapping(raw):
        raise MeizelError("invalid TypeScript dependencies")
    return raw


def _imports(raw: object) -> tuple[ModuleImport, ...]:
    if not is_object_list(raw):
        raise MeizelError("invalid TypeScript imports")
    result: list[ModuleImport] = []
    for row in raw:
        if not is_object_list(row) or len(row) != 3:
            raise MeizelError("invalid TypeScript import")
        specifier, targets, local = row
        if not isinstance(specifier, str) or not isinstance(local, bool):
            raise MeizelError("invalid TypeScript import")
        result.append(ModuleImport(specifier, _strings(targets), local))
    return tuple(result)


def _read_batch(
    raw: Mapping[str, object], paths: Iterable[str], result: TypeScriptDependencies
) -> None:
    sources = _table(raw.get("sources"))
    if sources.keys() != set(paths):
        raise MeizelError("incomplete TypeScript dependencies")
    for path, value in sources.items():
        row = _table(value)
        if row.get("error") == "invalid-typescript-source":
            result.problems.append((path, "invalid-typescript-source"))
            continue
        config, dynamic = row.get("config"), row.get("dynamic")
        if (config is not None and not isinstance(config, str)) or not isinstance(dynamic, bool):
            raise MeizelError("invalid TypeScript dependency source")
        result.sources[path] = SourceDependencies(_imports(row.get("imports")), config, dynamic)
    for path, value in _table(raw.get("projects")).items():
        row = _table(value)
        result.projects[path] = CompilerProject(
            _strings(row.get("sources")),
            _strings(row.get("references")),
            _strings(row.get("inputs")),
        )
    result.problems.extend(
        (path, "invalid-tsconfig") for path in _strings(raw.get("invalid_projects"))
    )


def scan_dependencies(
    universe: Universe, paths: tuple[str, ...], policy: Policy
) -> TypeScriptDependencies:
    result = TypeScriptDependencies()
    contents: dict[str, str] = {}
    for path in paths:
        try:
            contents[path] = universe.repo.load_text(path)
        except (OSError, UnicodeError, MeizelError):
            result.problems.append((path, "invalid-typescript-source"))
    if not contents and not any(map(is_project, universe.files)):
        return result
    try:
        _read_batch(dependency_batch(universe, contents, policy), contents, result)
    except (OSError, UnicodeError, ValueError, MeizelError):
        result.problems.append((".", "typescript-scanner-unavailable"))
    return result
