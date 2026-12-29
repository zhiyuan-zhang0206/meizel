"""Snapshot facts shared by runner discovery and the TypeScript dependency readers."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class SourceTestFacts:
    runner: str | None = None
    native_reasons: tuple[str, ...] = ()
    source_inputs: tuple[str, ...] = ()
    cwd_inputs: tuple[str, ...] = ()
    opaque_inputs: tuple[str, ...] = ()
    config_runner: str | None = None
    config_options: Mapping[str, object] | None = None
    network_globals: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RunnerProfile:
    runner: str
    package: str
    config: str | None
    files: tuple[str, ...]
    inputs: tuple[str, ...]
    incomplete_reason: str | None
    native_reasons: tuple[str, ...] = ()
    aliases: Mapping[str, str] = field(default_factory=dict[str, str])
    config_sources: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TypeScriptTestCatalog:
    profiles: tuple[RunnerProfile, ...] = ()
    native_reasons: Mapping[str, tuple[str, ...]] = field(
        default_factory=dict[str, tuple[str, ...]]
    )


@dataclass(frozen=True, slots=True)
class ModuleImport:
    specifier: str
    targets: tuple[str, ...]
    local: bool


@dataclass(frozen=True, slots=True)
class SourceDependencies:
    imports: tuple[ModuleImport, ...]
    config: str | None
    dynamic: bool


@dataclass(frozen=True, slots=True)
class CompilerProject:
    sources: tuple[str, ...]
    references: tuple[str, ...]
    inputs: tuple[str, ...]
    aliases: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True, slots=True)
class TypeScriptDependencies:
    sources: dict[str, SourceDependencies] = field(default_factory=dict[str, SourceDependencies])
    projects: dict[str, CompilerProject] = field(default_factory=dict[str, CompilerProject])
    problems: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    runner_facts: dict[str, SourceTestFacts] = field(default_factory=dict[str, SourceTestFacts])
