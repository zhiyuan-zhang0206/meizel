"""Untyped module specifiers and resolved snapshot inputs from the compiler."""

from __future__ import annotations

import hashlib
import json
import posixpath
from collections.abc import Iterable, Mapping

from meizel.allowances import Policy
from meizel.frontend_deps import compiler_identity
from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe, parent_of
from meizel.language.typescript.compiler import dependency_batch, load_ts_config
from meizel.source_text import is_mapping, is_object_list
from meizel.test_graph.dependencies import (
    CompilerProject,
    ModuleImport,
    SourceDependencies,
    SourceTestFacts,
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


def _runner_facts(raw: object, path: str, tracked: frozenset[str]) -> SourceTestFacts:
    facts = _table(raw)
    runner, config_runner = facts.get("runner"), facts.get("config_runner")
    if runner is not None and not isinstance(runner, str):
        raise MeizelError("invalid TypeScript runner")
    if config_runner is not None and not isinstance(config_runner, str):
        raise MeizelError("invalid TypeScript runner config")
    options = facts.get("config_options")
    source_inputs = _strings(facts.get("source_inputs"))
    opaque = set(_strings(facts.get("opaque_inputs")))
    if any(
        posixpath.normpath(posixpath.join(parent_of(path), value)) not in tracked
        for value in source_inputs
    ):
        opaque.add("typescript-unavailable-file-input")
    return SourceTestFacts(
        runner=runner,
        native_reasons=_strings(facts.get("native_reasons")),
        network_globals=_strings(facts.get("network_globals")),
        source_inputs=source_inputs,
        cwd_inputs=_strings(facts.get("cwd_inputs")),
        opaque_inputs=tuple(sorted(opaque)),
        config_runner=config_runner,
        config_options=None if options is None else _table(options),
    )


def _project_aliases(value: object) -> tuple[tuple[str, tuple[str, ...]], ...]:
    if not is_object_list(value):
        raise MeizelError("invalid TypeScript project aliases")
    result: list[tuple[str, tuple[str, ...]]] = []
    for entry in value:
        if not is_object_list(entry) or len(entry) != 2 or not isinstance(entry[0], str):
            raise MeizelError("invalid TypeScript project alias")
        result.append((entry[0], _strings(entry[1])))
    return tuple(result)


def _read_batch(
    raw: Mapping[str, object],
    paths: Iterable[str],
    tracked: frozenset[str],
    result: TypeScriptDependencies,
    *,
    include_tests: bool,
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
        imports = _imports(row.get("imports"))
        if include_tests:
            result.runner_facts[path] = _runner_facts(row.get("runner_facts"), path, tracked)
        result.sources[path] = SourceDependencies(imports, config, dynamic)
    for path, value in _table(raw.get("projects")).items():
        row = _table(value)
        result.projects[path] = CompilerProject(
            _strings(row.get("sources")),
            _strings(row.get("references")),
            _strings(row.get("inputs")),
            _project_aliases(row.get("aliases")),
        )
    result.problems.extend(
        (path, "invalid-tsconfig") for path in _strings(raw.get("invalid_projects"))
    )


def _cache_identity(
    universe: Universe,
    paths: tuple[str, ...],
    policy: Policy,
    *,
    include_tests: bool,
) -> bytes | None:
    try:
        compiler = compiler_identity(universe.repo.tree)
        if compiler is None:
            return None
        config = load_ts_config(policy)
        identity = (
            universe.repo.scanner_digest(),
            str(universe.root),
            compiler,
            config.package_dirs,
            config.aliases,
            include_tests,
            paths,
        )
        return json.dumps(identity, separators=(",", ":")).encode()
    except (OSError, UnicodeError, ValueError, MeizelError):
        return None


def _cache_key(
    universe: Universe, identity: bytes, digests: Mapping[str, str] | None
) -> str | None:
    digest = hashlib.sha256(identity)
    try:
        for path in sorted(universe.files):
            token = digests.get(path, "") if digests is not None else ""
            content = token.split(":")[1] if token.startswith("raw:") else None
            if not content:
                content = hashlib.sha256(universe.repo.load_bytes(path)).hexdigest()
            digest.update(path.encode())
            digest.update(b"\0")
            digest.update(content.encode())
            digest.update(b"\0")
        return f"tsdeps:py:v1:{digest.hexdigest()}"
    except (OSError, UnicodeError, MeizelError):
        return None


def _lookup_raw_sources(
    universe: Universe, identity: bytes, contents: Mapping[str, str], *, include_tests: bool
) -> tuple[dict[str, str], dict[str, Mapping[str, object]]]:
    keys: dict[str, str] = {}
    for path, source in contents.items():
        digest = hashlib.sha256(identity)
        digest.update(b"\0")
        digest.update(path.encode())
        digest.update(b"\0")
        digest.update(source.encode())
        keys[path] = f"tsraw:py:v1:{digest.hexdigest()}"

    stored = universe.repo.cache_get_many(keys.values())
    facts: dict[str, Mapping[str, object]] = {}
    for path, key in keys.items():
        if (encoded := stored.get(key)) is None:
            continue
        try:
            raw: object = json.loads(encoded)
            row = _table(raw)
            _strings(row.get("specifiers"))
            _strings(row.get("asset_urls"))
            if not isinstance(row.get("dynamic"), bool):
                continue
            if include_tests:
                _runner_facts(row.get("runner_facts"), path, universe.files)
            facts[path] = row
        except (ValueError, RecursionError, MeizelError):
            continue
    return keys, facts


def _from_cache(
    universe: Universe, key: str, paths: tuple[str, ...], *, include_tests: bool
) -> TypeScriptDependencies | None:
    value = universe.repo.cache_get_many((key,)).get(key)
    if value is None:
        return None
    try:
        raw: object = json.loads(value)
        result = TypeScriptDependencies()
        _read_batch(_table(raw), paths, universe.files, result, include_tests=include_tests)
    except (ValueError, RecursionError, MeizelError):
        return None
    return result


def scan_dependencies(
    universe: Universe,
    paths: tuple[str, ...],
    policy: Policy,
    include_tests: bool = False,  # noqa: FBT001, FBT002
    *,
    digests: Mapping[str, str] | None = None,
    use_cache: bool = True,
) -> TypeScriptDependencies:
    result = TypeScriptDependencies()
    if not paths and not any(map(is_project, universe.files)):
        return result
    identity = (
        _cache_identity(universe, paths, policy, include_tests=include_tests) if use_cache else None
    )
    key = _cache_key(universe, identity, digests) if identity is not None else None
    if (
        key is not None
        and (cached := _from_cache(universe, key, paths, include_tests=include_tests)) is not None
    ):
        return cached

    contents: dict[str, str] = {}
    for path in paths:
        try:
            contents[path] = universe.repo.load_text(path)
        except (OSError, UnicodeError, MeizelError):
            result.problems.append((path, "invalid-typescript-source"))
    if not contents and not any(map(is_project, universe.files)):
        return result
    raw_keys, raw_sources = (
        _lookup_raw_sources(universe, identity, contents, include_tests=include_tests)
        if identity is not None
        else ({}, {})
    )
    try:
        batch = dependency_batch(
            universe,
            contents,
            policy,
            include_tests=include_tests,
            raw_sources=raw_sources if identity is not None else None,
        )
        _read_batch(batch, contents, universe.files, result, include_tests=include_tests)
    except (OSError, UnicodeError, ValueError, MeizelError):
        result.problems.append((".", "typescript-scanner-unavailable"))
        return result

    # A mutable checkout may have changed while the compiler was reading it.
    if (
        key is not None
        and contents.keys() == set(paths)
        and identity is not None
        and _cache_identity(universe, paths, policy, include_tests=include_tests) == identity
        and _cache_key(universe, identity, None) == key
    ):
        resolved = dict(batch)
        independent = resolved.pop("independent_sources", {})
        rows = {key: json.dumps(resolved, separators=(",", ":"))}
        if is_mapping(independent):
            rows.update(
                {
                    raw_keys[path]: json.dumps(facts, separators=(",", ":"))
                    for path, facts in independent.items()
                    if path in raw_keys
                }
            )
        universe.repo.cache_put_many(rows)
    return result
