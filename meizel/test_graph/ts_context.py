"""Resolve imports whose meaning depends on the project or runner consuming them."""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence, Set
from dataclasses import dataclass, field

from meizel.test_graph.dependency_paths import file_at, local_path, scope_node
from meizel.test_graph.ts_runner_model import SourceDependencies

_PREFIX = "\0ts-context:"
_MODULE_SUFFIXES = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".d.ts", ".json")
_IMPORT_SUFFIX = re.compile(r"[?#]")


def clean_specifier(specifier: str) -> str:
    start = int(specifier.startswith("#"))
    return specifier[:start] + _IMPORT_SUFFIX.split(specifier[start:], maxsplit=1)[0]


def context_path(context: str, path: str) -> str:
    return f"{_PREFIX}{path}\0{context}"


def contextual_source(path: str) -> str | None:
    if path.startswith(_PREFIX):
        return path.removeprefix(_PREFIX).split("\0", 1)[0]
    return None


@dataclass(frozen=True, slots=True)
class ResolveContext:
    identity: str
    package: str
    roots: Mapping[str, Set[str]]
    aliases: Mapping[str, str]
    project_aliases: Sequence[tuple[str, tuple[str, ...]]]


@dataclass(frozen=True, slots=True)
class ContextEdges:
    inputs: Mapping[str, set[str]]
    resolved: set[tuple[str, str]]
    missing: set[tuple[str, str]]
    unresolved: set[tuple[str, str]]


@dataclass(frozen=True, slots=True)
class CandidateInputs:
    sources: Mapping[str, SourceDependencies]
    styles: Mapping[str, set[str]]
    public_urls: Mapping[str, set[str]]
    files: Set[str]
    missing_public_urls: Set[tuple[str, str]]


@dataclass(frozen=True, slots=True)
class _ResolvedContext:
    reverse: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    inputs: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    resolved: set[tuple[str, str]] = field(default_factory=set[tuple[str, str]])
    missing: set[tuple[str, str]] = field(default_factory=set[tuple[str, str]])
    unresolved: set[tuple[str, str]] = field(default_factory=set[tuple[str, str]])


def _project_targets(
    aliases: Sequence[tuple[str, tuple[str, ...]]], specifier: str
) -> tuple[str, ...] | None:
    preferred: tuple[int, str, tuple[str, ...]] | None = None
    for pattern, targets in aliases:
        if pattern == specifier:
            return targets
        prefix, star, suffix = pattern.partition("*")
        if (
            star
            and specifier.startswith(prefix)
            and specifier.endswith(suffix)
            and len(specifier) >= len(prefix) + len(suffix)
            and (preferred is None or len(prefix) > preferred[0])
        ):
            preferred = len(prefix), specifier[len(prefix) : len(specifier) - len(suffix)], targets
    if preferred is None:
        return None
    _, captured, targets = preferred
    return tuple(target.replace("*", captured) for target in targets)


def _module_targets(files: Set[str], target: str) -> set[str]:
    normalized = local_path("", target)
    if normalized is None or "node_modules" in normalized.split("/"):
        return set()
    if normalized in files:
        return {normalized}
    candidates: list[str] = []
    for extension, replacements in (
        (".js", (".ts", ".tsx", ".d.ts")),
        (".jsx", (".tsx", ".ts", ".d.ts")),
        (".mjs", (".mts", ".d.mts")),
        (".cjs", (".cts", ".d.cts")),
    ):
        if normalized.endswith(extension):
            candidates.extend(normalized.removesuffix(extension) + item for item in replacements)
    index = file_at("" if normalized == "." else normalized, "index")
    candidates.extend(normalized + suffix for suffix in _MODULE_SUFFIXES)
    candidates.extend(index + suffix for suffix in _MODULE_SUFFIXES)
    return {candidate for candidate in candidates if candidate in files}


def _runner_target(aliases: Mapping[str, str], specifier: str) -> str | None:
    for key, target in aliases.items():
        if specifier == key:
            return target
        if specifier.startswith(key + "/"):
            return file_at(target, specifier[len(key) + 1 :])
    return None


def _module_edges(
    sources: CandidateInputs, scope: ResolveContext, path: str, result: _ResolvedContext
) -> set[str]:
    facts = sources.sources.get(path)
    if facts is None:
        return set(sources.styles.get(path, ()))
    walked: set[str] = set()
    for dep in facts.imports:
        specifier = clean_specifier(dep.specifier)
        replacement = _runner_target(scope.aliases, specifier)
        candidates = (
            (replacement,)
            if replacement is not None
            else _project_targets(scope.project_aliases, specifier)
            if not dep.targets
            else None
        )
        targets = {
            target
            for candidate in candidates or ()
            for target in _module_targets(sources.files, candidate)
        }
        as_bytes = dep.specifier[len(specifier) :] in {"?raw", "?url"}
        if targets:
            result.resolved.add((path, dep.specifier))
            extras = targets.difference(dep.targets)
            if extras:
                result.inputs[path].update(
                    scope_node("bytes", target) if as_bytes else target for target in extras
                )
            if not as_bytes:
                walked.update(targets)
        elif not path.endswith(".d.ts"):
            if replacement is not None and "node_modules" not in replacement.split("/"):
                result.missing.add((path, dep.specifier))
            elif dep.local and not dep.targets and not specifier.startswith((".", "/")):
                result.unresolved.add((path, dep.specifier))
        if not as_bytes:
            walked.update(dep.targets)
    return walked


def resolve_context(sources: CandidateInputs, scope: ResolveContext) -> ContextEdges:
    """Project contextual edges through only the consumers that see this resolution."""
    result = _ResolvedContext()
    visited = set(scope.roots)
    pending = deque(visited)
    while pending:
        path = pending.popleft()
        dependencies = _module_edges(sources, scope, path, result)
        for url in sources.public_urls.get(path, ()):
            key = (path, url)
            target = file_at(scope.package, f"public/{url}")
            if target in sources.files:
                result.resolved.add(key)
                result.inputs[path].add(scope_node("bytes", target))
            elif key in sources.missing_public_urls:
                result.unresolved.add(key)
        for dependency in dependencies:
            if dependency not in visited:
                visited.add(dependency)
                pending.append(dependency)
            result.reverse[dependency].add(path)

    # Only paths above a contextual input need a separate graph node. The rest of
    # the normal import graph is already represented by its physical file nodes.
    affected = set(result.inputs)
    pending = deque(affected)
    edges: dict[str, set[str]] = defaultdict(set)
    while pending:
        path = pending.popleft()
        marker = context_path(scope.identity, path)
        edges[marker].update(result.inputs.get(path, ()))
        for root in scope.roots.get(path, ()):
            edges[root].add(marker)
        for consumer in result.reverse.get(path, ()):
            edges[context_path(scope.identity, consumer)].add(marker)
            if consumer not in affected:
                affected.add(consumer)
                pending.append(consumer)
    return ContextEdges(edges, result.resolved, result.missing, result.unresolved)
