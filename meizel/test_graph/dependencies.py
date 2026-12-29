"""Snapshot-local file consumption shared by impact projections."""

from __future__ import annotations

import json
import re
import tomllib
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from typing import Protocol

from meizel.allowances import POLICY, Policy, parse, parse_snapshot
from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe, parent_of
from meizel.source_text import is_mapping, is_object_list, object_mapping, object_of
from meizel.test_graph.dependency_paths import file_at, local_path, path_owner, scope_node, within
from meizel.test_graph.model import FileTestFacts, matches_native_path
from meizel.test_graph.ts_context import (
    CandidateInputs,
    ResolveContext,
    clean_specifier,
    contextual_source,
    resolve_context,
)
from meizel.test_graph.ts_runner import discover_typescript_tests
from meizel.test_graph.ts_runner_model import (
    CompilerProject,
    ModuleImport,
    RunnerProfile,
    SourceDependencies,
    SourceTestFacts,
    TypeScriptDependencies,
)

__all__ = [
    "CompilerProject",
    "ModuleImport",
    "RunnerProfile",
    "SourceDependencies",
    "SourceTestFacts",
    "TypeScriptDependencies",
]


_PNPM_LOCK = "pnpm-lock.yaml"
_PNPM_WORKSPACE = "pnpm-workspace.yaml"
_TS_LOADERS = frozenset(
    {
        "?raw",
        "?url",
        "?inline",
        "?react",
        "?worker",
        "?sharedworker",
        "?worker&url",
        "?worker&inline",
    }
)
_PY_PINS = ("pyproject.toml", "uv.lock", "pytest.ini", ".python-version")
_TS_DEPENDENCIES = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_GLOBAL_FILES = frozenset({POLICY, "meizel.toml"})
_GLOBAL_PREFIXES = (".github/workflows/", ".github/actions/")
_NODE_BUILTINS = frozenset(
    [
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "stream",
        "string_decoder",
        "sys",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    ]
)
_CSS_IMPORT = re.compile(r"""@import\s+["']([^"']+)["']|url\(\s*["']?([^"'\s)]+)""")


SOURCE_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")


def is_project(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("tsconfig") and name.endswith(".json")


@dataclass(frozen=True, slots=True)
class PythonTestInputs:
    profiles: tuple[RunnerProfile, ...]
    native_reasons: Mapping[str, str]
    forbidden: Mapping[str, str]
    closure_groups: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...]
    unbounded: Mapping[str, str]
    sources: Mapping[str, FileTestFacts]


class _TypeScriptReader(Protocol):
    def __call__(
        self,
        universe: Universe,
        paths: tuple[str, ...],
        policy: Policy,
        *,
        include_tests: bool,
        digests: Mapping[str, str] | None = None,
        use_cache: bool = True,
    ) -> TypeScriptDependencies: ...


@dataclass(frozen=True, slots=True)
class DependencyReaders:
    enabled: Callable[[Policy], set[str]]
    python_edges: Callable[[Universe, Sequence[str], int | None], dict[str, set[str]] | None]
    typescript: _TypeScriptReader
    python_tests: (
        Callable[[DependencySnapshot, Mapping[str, str] | None], PythonTestInputs] | None
    ) = None
    snapshot_digests: Callable[[DependencySnapshot], Mapping[str, str]] | None = None


@dataclass(frozen=True, slots=True)
class ImpactQuery:
    changed: Sequence[str]
    language: str
    jobs: int | None
    base_requested: bool
    include_tests: bool = False
    package: str | None = None
    config: str | None = None
    use_cache: bool = True
    digests: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class DependencySnapshot:
    universe: Universe
    tracked: frozenset[str]
    unavailable: frozenset[str]
    directory_links: frozenset[str]
    base: bool = False


@dataclass(frozen=True, order=True, slots=True)
class Issue:
    path: str
    code: str


@dataclass(frozen=True, slots=True)
class ImpactedFiles:
    decision: str
    reason: str
    files: tuple[str, ...] = ()
    projects: tuple[str, ...] = ()
    diagnostics: tuple[Issue, ...] = ()
    full_scopes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Consumption:
    reverse: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    problems: dict[Issue, set[str]] = field(default_factory=lambda: defaultdict(set))
    output: dict[str, str] = field(default_factory=dict[str, str])
    profiles: list[RunnerProfile] = field(default_factory=list[RunnerProfile])
    native_reasons: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    forbidden: dict[str, str] = field(default_factory=dict[str, str])
    opaque: dict[str, str] = field(default_factory=dict[str, str])
    pytest_unbounded: dict[str, str] = field(default_factory=dict[str, str])
    unanchored_sites: dict[str, tuple[tuple[int, str], ...]] = field(
        default_factory=dict[str, tuple[tuple[int, str], ...]]
    )
    ts_facts: dict[str, SourceTestFacts] = field(default_factory=dict[str, SourceTestFacts])
    lockfiles: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    projects: set[str] = field(default_factory=set[str])
    execution_roots: set[str] = field(default_factory=set[str])
    contract_paths: set[tuple[str, bool]] = field(default_factory=set[tuple[str, bool]])
    available: set[str] = field(default_factory=set[str])
    global_files: set[str] = field(default_factory=lambda: set(_GLOBAL_FILES))
    global_prefixes: set[str] = field(default_factory=lambda: set(_GLOBAL_PREFIXES))

    def consumes(self, consumer: str, inputs: Iterable[str]) -> None:
        for path in inputs:
            if path != consumer:
                self.reverse.setdefault(path, set()).add(consumer)

    def consumes_bytes(self, consumer: str, inputs: Iterable[str]) -> None:
        # Reading a file's bytes does not execute the file or follow its dependencies.
        self.consumes(consumer, (scope_node("bytes", path) for path in inputs))

    def problem(self, path: str, code: str, scope: str | None = None) -> None:
        if scope == "":
            scope = parent_of(path) or path
        self.problems[Issue(path, code)].add("." if scope is None else scope)

    def reachable(self, seeds: set[str], *, include_dynamic: bool = True) -> set[str]:
        reached = seeds | {
            node for path in seeds if (node := scope_node("bytes", path)) in self.reverse
        }
        return self.consumers_of(reached, include_dynamic=include_dynamic)

    def consumers_of(self, seeds: set[str], *, include_dynamic: bool = True) -> set[str]:
        reached = set(seeds)
        pending = deque(seeds)
        while pending:
            for consumer in self.reverse.get(pending.popleft(), set()) - reached:
                if include_dynamic or not consumer.startswith("\0ts-dynamic-inputs:"):
                    reached.add(consumer)
                    pending.append(consumer)
        return reached

    def forward_inputs(self) -> dict[str, set[str]]:
        result: dict[str, set[str]] = defaultdict(set)
        for path, consumers in self.reverse.items():
            for consumer in consumers:
                result[consumer].add(path)
        return result

    def local_scopes(self, path: str) -> Iterable[str]:
        while path:
            yield path
            if path in self.execution_roots:
                break
            path = parent_of(path)

    def relevant_problems(self, paths: set[str], *, include_inputs: bool) -> dict[Issue, set[str]]:
        """Match issue owners to the requested files and, for runner plans, their inputs."""
        if not self.problems:
            return {}
        forward = self.forward_inputs() if include_inputs else {}
        # A dynamic candidate is a possible input to an already unbounded file.
        forward = {
            path: children
            for path, children in forward.items()
            if not path.startswith("\0ts-dynamic-inputs:")
        }
        inputs = input_paths(forward, "", paths) if include_inputs else paths
        physical: set[str] = set()
        for path in inputs:
            if path.startswith("\0contract:"):
                physical.update(
                    source.removeprefix("\0bytes:")
                    for source in forward.get(path, ())
                    if source.startswith("\0bytes:")
                )
            elif path.startswith(("\0py-pins:", "\0ts-pins:", "\0project:")):
                physical.add(path.split(":", 1)[1])
            elif source := contextual_source(path):
                physical.add(source)
            elif not path.startswith("\0"):
                physical.add(path)
        scopes = {"."}
        for path in physical:
            scopes.update(self.local_scopes(path))
        return {
            issue: selected
            for issue, owners in self.problems.items()
            if (selected := owners & scopes)
        }


def input_paths(
    dependencies: Mapping[str, set[str]], test: str, direct: set[str] | None = None
) -> set[str]:
    found = {test}
    pending = deque([test] if direct is None else direct)
    if direct is not None:
        found.update(direct)
    while pending:
        for path in dependencies.get(pending.popleft(), set()) - found:
            found.add(path)
            pending.append(path)
    return found


def runner_profile_node(profile: RunnerProfile) -> str:
    return scope_node("runner", f"{profile.runner}:{profile.package}:{profile.config or ''}")


def _add_profiles(graph: Consumption, profiles: Iterable[RunnerProfile]) -> None:
    for profile in profiles:
        graph.profiles.append(profile)
        marker = runner_profile_node(profile)
        graph.consumes_bytes(marker, profile.config_sources)
        graph.consumes(marker, set(profile.inputs) - set(profile.config_sources))
        pin_kind = "py-pins" if profile.runner == "pytest" else "ts-pins"
        graph.consumes(runner_profile_node(profile), [scope_node(pin_kind, profile.package)])
        for path in profile.files:
            graph.consumes(path, [runner_profile_node(profile)])


def _attach_runner_inputs(graph: Consumption, profiles: Iterable[RunnerProfile]) -> None:
    suites = [
        (profile.package, set(profile.files)) for profile in profiles if profile.runner != "pytest"
    ]
    if not suites:
        return
    for source, facts in graph.ts_facts.items():
        if not facts.cwd_inputs:
            continue
        consumers = graph.consumers_of({source}, include_dynamic=False)
        for package, files in suites:
            tests = consumers & files
            if not tests:
                continue
            targets = {local_path(package, path) for path in facts.cwd_inputs}
            available = {path for path in targets if path is not None and path in graph.available}
            for test in tests:
                graph.consumes_bytes(test, available)
                if targets != available:
                    graph.opaque.setdefault(test, "unresolved-runner-input")


def _package_name(spec: str) -> str:
    return "/".join(spec.split("/")[: 2 if spec.startswith("@") else 1])


def _strings(raw: object) -> tuple[str, ...] | None:
    if not is_object_list(raw) or not all(isinstance(item, str) for item in raw):
        return None
    return tuple(item for item in raw if isinstance(item, str))


def _within_patterns(relative: str, patterns: Sequence[str]) -> bool:
    selected = False
    for pattern in patterns:
        glob = pattern.removeprefix("!").removeprefix("./").rstrip("/")
        # The subset used by package-manager workspace manifests. Unsupported syntax is rejected
        # at admission so it cannot make a member silently disappear.
        expression = re.escape(glob).replace(r"\*\*/", "(?:.*/)?")
        expression = (
            expression.replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
        )
        if re.fullmatch(expression, relative):
            selected = not pattern.startswith("!")
    return selected


def _pnpm_members(text: str) -> tuple[str, ...]:
    lines = iter(text.splitlines())
    for line in lines:
        if not line.startswith("packages:"):
            continue
        remainder = line.partition(":")[2].partition("#")[0].strip()
        if remainder:
            if not (remainder.startswith("[") and remainder.endswith("]")):
                raise ValueError("invalid pnpm workspace packages")
            return tuple(
                word.strip().strip("\"'") for word in remainder[1:-1].split(",") if word.strip()
            )
        patterns: list[str] = []
        for entry in lines:
            part = entry.partition("#")[0].strip()
            if not part:
                continue
            if part.startswith("- "):
                patterns.append(part[2:].strip().strip("\"'"))
            elif entry[0].isspace():
                raise ValueError("invalid pnpm workspace packages")
            else:
                break
        return tuple(patterns)
    return ("**",)


def _read_manifest(universe: Universe, path: str) -> Mapping[str, object]:
    raw = object_of(json.loads, universe.repo.load_text(path))
    if not is_mapping(raw):
        raise ValueError("invalid package manifest")
    return raw


@dataclass(frozen=True, slots=True)
class TypeScriptLayout:
    packages: dict[str, Mapping[str, object]] = field(
        default_factory=dict[str, Mapping[str, object]]
    )
    providers: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    installs: dict[str, frozenset[str]] = field(default_factory=dict[str, frozenset[str]])
    patches: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    workspaces: dict[str, tuple[str, ...]] = field(default_factory=dict[str, tuple[str, ...]])
    roots: set[str] = field(default_factory=set[str])

    def dependencies(self, package: str) -> dict[str, object]:
        result: dict[str, object] = {}
        manifest = self.packages.get(package, {})
        for kind in _TS_DEPENDENCIES:
            section = manifest.get(kind)
            if is_mapping(section):
                result.update(section)
        return result

    def installations(self, owner: str) -> set[str]:
        return {
            root
            for root, patterns in self.workspaces.items()
            if within(owner, root)
            and (root == owner or _within_patterns(owner[len(root) + bool(root) :], patterns))
        }


def _pnpm_importers(text: str) -> frozenset[str]:
    result: set[str] = set()
    in_importers = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_importers = line.startswith("importers:")
        elif in_importers and line.startswith("  ") and not line.startswith("   "):
            name, separator, _ = line.strip().partition(":")
            if separator:
                result.add(name.strip("\"'"))
    return frozenset(result)


def _pnpm_patches(text: str) -> Iterable[str]:
    in_patches = False
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_patches = line.startswith("patchedDependencies:")
        elif in_patches and line.startswith("  ") and not line.startswith("   "):
            _, separator, value = line.strip().partition(":")
            if separator and (path := value.partition("#")[0].strip().strip("\"'")):
                yield path


def _typescript_layout(universe: Universe, graph: Consumption, policy: Policy) -> TypeScriptLayout:
    layout = TypeScriptLayout()
    explicit = {
        path.removeprefix("./").rstrip("/") for path in policy.names("typescript", "package-dir")
    }
    explicit = {"" if path == "." else path for path in explicit}
    project_roots: set[str] = set()
    for path in sorted(universe.files):
        name, root = path.rsplit("/", 1)[-1], parent_of(path)
        try:
            if name == "package.json":
                manifest = _read_manifest(universe, path)
                layout.packages[root] = manifest
                package_name = manifest.get("name")
                if isinstance(package_name, str) and (not explicit or root in explicit):
                    layout.providers[package_name].add(root)
                pnpm = manifest.get("pnpm")
                patches = pnpm.get("patchedDependencies") if is_mapping(pnpm) else None
                if is_mapping(patches):
                    layout.patches[root].update(
                        value for value in patches.values() if isinstance(value, str)
                    )
            elif name == _PNPM_WORKSPACE:
                text = universe.repo.load_text(path)
                layout.workspaces[root] = _pnpm_members(text)
                layout.patches[root].update(_pnpm_patches(text))
            elif name == _PNPM_LOCK:
                layout.roots.add(root)
            elif is_project(path):
                project_roots.add(root)
        except (OSError, UnicodeError, ValueError, MeizelError):
            graph.problem(path, "invalid-typescript-layout", root)
    for root, patterns in layout.workspaces.items():
        layout.roots.add(root)
        if any(not p or p.startswith("/") or any(char in p for char in "[]{}\\") for p in patterns):
            graph.problem(file_at(root, _PNPM_WORKSPACE), "invalid-typescript-layout", root)
    for root, manifest in layout.packages.items():
        if (
            not root
            or root in explicit
            or layout.installations(root)
            or any(within(project, root) for project in project_roots)
            or any(
                key in manifest
                for key in ("scripts", "main", "exports", "types", *_TS_DEPENDENCIES)
            )
        ):
            layout.roots.add(root)
    for root in sorted(project_roots, key=len):
        if not any(within(root, package) for package in layout.roots):
            layout.roots.add(root)
    for root in layout.workspaces:
        path = file_at(root, _PNPM_LOCK)
        if path not in universe.files:
            continue
        try:
            layout.installs[path] = _pnpm_importers(universe.repo.load_text(path))
        except (OSError, UnicodeError, MeizelError):
            graph.problem(path, "invalid-typescript-layout", root)
    return layout


def _package_pins(
    graph: Consumption, universe: Universe, layout: TypeScriptLayout, owner: str
) -> None:
    workspaces = layout.installations(owner)
    local_lock = file_at(owner, _PNPM_LOCK)
    has_local_lock = local_lock in universe.files
    pins = {file_at(owner, "package.json"), file_at(owner, ".npmrc"), ".npmrc", local_lock}
    for root in workspaces:
        pins.add(file_at(root, _PNPM_WORKSPACE))
        path = file_at(root, _PNPM_LOCK)
        if path not in universe.files or root == owner:
            continue
        relative = owner[len(root) + bool(root) :]
        verified = relative in layout.installs.get(path, frozenset())
        if not has_local_lock or verified:
            pins.update((path, file_at(root, "package.json"), file_at(root, ".npmrc")))
            if not verified:
                graph.problem(path, "unverified-workspace-lock", owner)
    for root in workspaces | {owner}:
        if root != owner and has_local_lock and file_at(root, _PNPM_LOCK) not in pins:
            continue
        for patch in layout.patches.get(root, ()):
            target = local_path(root, patch)
            if target is not None and target in universe.files:
                pins.add(target)
            else:
                graph.problem(file_at(root, "package.json"), "invalid-typescript-patch", owner)
    admitted = pins & universe.files
    graph.consumes(scope_node("ts-pins", owner), admitted)
    graph.lockfiles[scope_node("ts-pins", owner)].update(
        pin for pin in admitted if pin.rsplit("/", 1)[-1] == _PNPM_LOCK
    )


def _add_typescript(
    universe: Universe,
    graph: Consumption,
    policy: Policy,
    readers: DependencyReaders,
    query: ImpactQuery,
) -> None:
    layout = _typescript_layout(universe, graph, policy)
    paths = universe.files_ending(SOURCE_EXTENSIONS)
    scan = readers.typescript(
        universe,
        paths,
        policy,
        include_tests=True,
        digests=query.digests,
        use_cache=query.use_cache,
    )
    _admit_workspace_assets(universe, layout, scan)
    owners = {path: path_owner(path, layout.roots) for path in paths}
    packages = set(owners.values()) | layout.roots
    graph.execution_roots.update(packages)
    for owner in packages:
        _package_pins(graph, universe, layout, owner)
    for path, owner in owners.items():
        graph.output[path] = "typescript"
        graph.consumes(path, [scope_node("ts-pins", owner)])
        graph.consumes_bytes(scope_node("ts-contents", owner), [path])
    for path, code in scan.problems:
        graph.problem(path, code, path_owner(path, layout.roots))
    styles: dict[str, set[str]] = {}
    public_urls: dict[str, set[str]] = {}
    public_missing: set[tuple[str, str]] = set()
    for path in universe.files_ending((".css",)):
        targets, urls, missing = _add_css(universe, graph, path, layout)
        styles[path] = targets
        if urls:
            public_urls[path] = urls
            public_missing.update((path, url) for url in missing)
    profiles = _add_typescript_tests(universe, graph, layout, scan, query, policy)
    inputs = CandidateInputs(scan.sources, styles, public_urls, universe.files, public_missing)
    resolved = _add_ts_resolution_contexts(graph, scan, layout, profiles, inputs, query)
    for path, _url in public_missing - resolved:
        graph.problem(path, "unresolved-stylesheet-input", path_owner(path, layout.roots))
    providers = _add_ts_imports(graph, layout, owners, scan, resolved)
    _add_workspace_dependencies(graph, layout, packages, providers)
    for config, project in scan.projects.items():
        graph.projects.add(config)
        marker = scope_node("project", config)
        graph.consumes(marker, (*project.sources, config))
        graph.consumes(marker, (scope_node("project", ref) for ref in project.references))
        graph.consumes(config, project.inputs)
        for source in project.sources:
            if source in owners:
                graph.consumes(source, [config])
        owner = path_owner(config, layout.roots)
        graph.consumes(marker, [scope_node("ts-pins", owner)])
        for ref in project.references:
            target = path_owner(ref, layout.roots)
            if owner != target:
                graph.consumes(scope_node("ts-pins", owner), [scope_node("ts-pins", target)])
                providers[owner].add(target)

    dynamic = {src for src, facts in scan.sources.items() if facts.dynamic}
    if dynamic:
        _add_dynamic_imports(universe, graph, layout, dynamic, providers)


def _add_typescript_tests(
    universe: Universe,
    graph: Consumption,
    layout: TypeScriptLayout,
    scan: TypeScriptDependencies,
    query: ImpactQuery,
    policy: Policy,
) -> tuple[RunnerProfile, ...]:
    explicit = ()
    if query.config is not None:
        package = (
            query.package if query.package is not None else path_owner(query.config, layout.roots)
        )
        target = local_path(package, query.config)
        if target is not None and target in universe.files:
            explicit = (target,)
    catalog = discover_typescript_tests(universe, layout.roots, scan, explicit_configs=explicit)
    if not query.include_tests:
        return catalog.profiles
    _add_profiles(graph, catalog.profiles)
    native_paths = policy.names("test-graph", "native-paths")
    for profile in catalog.profiles:
        for path in profile.files:
            if matches_native_path(path, native_paths):
                graph.native_reasons[path].add("native-path")
    for path, reasons in catalog.native_reasons.items():
        graph.native_reasons[path].update(reasons)
    guarded = set(policy.names("test-graph", "guarded-globals"))
    for path, facts in scan.runner_facts.items():
        graph.ts_facts[path] = (
            replace(facts, native_reasons=(*facts.native_reasons, "network-input"))
            if not guarded.issuperset(facts.network_globals)
            else facts
        )
        targets = [local_path(parent_of(path), value) for value in facts.source_inputs]
        graph.consumes_bytes(path, (target for target in targets if target in universe.files))
        if facts.opaque_inputs:
            graph.opaque.setdefault(path, min(facts.opaque_inputs))
    return catalog.profiles


def _project_contexts(
    scan: TypeScriptDependencies, layout: TypeScriptLayout, query: ImpactQuery
) -> Iterable[ResolveContext]:
    for config, project in sorted(scan.projects.items()):
        if not project.sources:
            continue
        project_node = scope_node("project", config)
        roots = {
            source: {project_node} if query.include_tests else {source, project_node}
            for source in project.sources
        }
        yield ResolveContext(config, path_owner(config, layout.roots), roots, {}, project.aliases)


def _runner_contexts(
    scan: TypeScriptDependencies,
    layout: TypeScriptLayout,
    profiles: Iterable[RunnerProfile],
    query: ImpactQuery,
) -> Iterable[ResolveContext]:
    for profile in profiles:
        if profile.incomplete_reason is not None:
            continue
        marker = runner_profile_node(profile)
        roots = set(profile.files)
        if not query.include_tests and profile.aliases:
            roots.update(
                source
                for source in scan.sources
                if path_owner(source, layout.roots) == profile.package
            )
        default = file_at(profile.package, "tsconfig.json")
        groups: dict[str, dict[str, set[str]]] = defaultdict(dict)
        for source in roots:
            facts = scan.sources.get(source)
            config = (
                facts.config if facts is not None and facts.config in scan.projects else default
            )
            groups[config][source] = {source}
        if not groups:
            groups[default] = {}
        setups = set(profile.inputs) - set(profile.config_sources)
        for config, members in groups.items():
            for setup in setups:
                members.setdefault(setup, set()).add(marker)
            project = scan.projects.get(config)
            yield ResolveContext(
                f"{marker}\0{config}",
                profile.package,
                members,
                profile.aliases,
                project.aliases if project is not None else (),
            )


def _add_ts_resolution_contexts(
    graph: Consumption,
    scan: TypeScriptDependencies,
    layout: TypeScriptLayout,
    profiles: tuple[RunnerProfile, ...],
    inputs: CandidateInputs,
    query: ImpactQuery,
) -> set[tuple[str, str]]:
    resolved: set[tuple[str, str]] = set()
    unresolved: dict[str, set[tuple[str, str]]] = defaultdict(set)
    project_aliases = any(project.aliases for project in scan.projects.values())
    runner_aliases = any(profile.aliases for profile in profiles)
    for context in (
        *_project_contexts(scan, layout, query),
        *_runner_contexts(scan, layout, profiles, query),
    ):
        runner = context.identity.startswith("\0runner:")
        if not (
            context.aliases
            or context.project_aliases
            or inputs.public_urls
            or (runner and (project_aliases or runner_aliases))
        ):
            continue
        view = resolve_context(inputs, context)
        for source, paths in view.inputs.items():
            graph.consumes(source, paths)
        for path, _ in view.missing:
            graph.problem(path, "unresolved-typescript-import", context.package)
        resolved.update(view.resolved)
        if runner:
            unresolved[context.package].update(view.unresolved - view.resolved)
    for package, problems in unresolved.items():
        for path, specifier in problems & resolved:
            code = (
                "unresolved-stylesheet-input"
                if (path, specifier) in inputs.missing_public_urls
                else "unresolved-typescript-import"
            )
            graph.problem(path, code, package)
    return resolved


def _add_ts_imports(
    graph: Consumption,
    layout: TypeScriptLayout,
    owners: Mapping[str, str],
    scan: TypeScriptDependencies,
    resolved: set[tuple[str, str]],
) -> defaultdict[str, set[str]]:
    import_providers: defaultdict[str, set[str]] = defaultdict(set)
    for src, facts in scan.sources.items():
        owner = owners[src]
        if facts.config is not None:
            graph.consumes(src, [facts.config])
        for dependency in facts.imports:
            spec = dependency.specifier
            clean = clean_specifier(spec)
            name = _package_name(clean)
            suffix = spec[len(clean) :]
            if suffix and suffix not in _TS_LOADERS:
                graph.problem(src, "unknown-typescript-loader", owner)
            if dependency.targets:
                if suffix in ("?raw", "?url"):
                    graph.consumes_bytes(src, dependency.targets)
                else:
                    graph.consumes(src, dependency.targets)
                for target in dependency.targets:
                    provider = path_owner(target, layout.roots)
                    if provider != owner:
                        import_providers[owner].add(provider)
                        graph.consumes(src, [scope_node("ts-pins", provider)])
            elif (
                (dependency.local or name in layout.providers)
                and name not in _NODE_BUILTINS
                and not spec.startswith("node:")
                and not src.endswith(".d.ts")
                and (src, spec) not in resolved
            ):
                providers = layout.providers.get(name, set())
                graph.problem(src, "unresolved-typescript-import", owner)
                for provider in providers:
                    graph.consumes(
                        src, [scope_node("ts-contents", provider), scope_node("ts-pins", provider)]
                    )
    return import_providers


def _add_workspace_dependencies(
    graph: Consumption,
    layout: TypeScriptLayout,
    packages: set[str],
    import_providers: defaultdict[str, set[str]],
) -> None:
    for owner in packages:
        observed = import_providers.get(owner, set()).copy()
        for name, version in layout.dependencies(owner).items():
            providers = layout.providers.get(name, set())
            if isinstance(version, str) and version.startswith(("file:", "link:")):
                target = local_path(owner, version.split(":", 1)[1])
                if target in layout.packages:
                    providers = {target}
                else:
                    graph.problem(
                        file_at(owner, "package.json"), "invalid-typescript-layout", owner
                    )
            if not providers and isinstance(version, str) and version.startswith("workspace:"):
                graph.problem(file_at(owner, "package.json"), "invalid-typescript-layout", owner)
            for provider in providers - {owner}:
                graph.consumes(scope_node("ts-pins", owner), [scope_node("ts-pins", provider)])
                import_providers[owner].add(provider)
                if provider not in observed:
                    graph.consumes(
                        scope_node("ts-pins", owner), [scope_node("ts-contents", provider)]
                    )


def _add_dynamic_imports(
    universe: Universe,
    graph: Consumption,
    layout: TypeScriptLayout,
    dynamic: set[str],
    providers: Mapping[str, set[str]],
) -> None:
    packages = {path_owner(path, layout.roots) for path in dynamic}
    pending = deque(packages)
    while pending:
        for provider in providers.get(pending.popleft(), set()) - packages:
            packages.add(provider)
            pending.append(provider)
    for package in packages:
        marker = scope_node("ts-dynamic-inputs", package)
        graph.consumes(marker, [scope_node("ts-pins", package)])
        graph.consumes(
            marker,
            (scope_node("ts-dynamic-inputs", provider) for provider in providers.get(package, ())),
        )
    for path in universe.files:
        package = path_owner(path, layout.roots)
        if package in packages:
            graph.consumes_bytes(scope_node("ts-dynamic-inputs", package), [path])
    for path in dynamic:
        package = path_owner(path, layout.roots)
        graph.consumes(path, [scope_node("ts-dynamic-inputs", package)])
        graph.opaque.setdefault(path, f"dynamic-import:{path}")


def _css_export_targets(exports: object) -> Iterable[str]:
    if isinstance(exports, str):
        yield exports
    elif is_object_list(exports):
        for entry in exports:
            yield from _css_export_targets(entry)
    elif is_mapping(exports):
        for key in ("style", "sass", "import", "require", "default"):
            yield from _css_export_targets(exports.get(key))


def _workspace_resource_targets(
    universe: Universe, layout: TypeScriptLayout, spec: str
) -> set[str]:
    name = _package_name(spec)
    subpath = spec[len(name) :].lstrip("/")
    requested = "./" + subpath if subpath else "."
    targets = set()
    for provider in layout.providers.get(name, ()):
        exports = layout.packages[provider].get("exports")
        if exports is None:
            relative = (
                [subpath]
                if subpath
                else list(_css_export_targets(layout.packages[provider].get("style")))
            )
        elif not is_mapping(exports) or not any(key.startswith(".") for key in exports):
            relative = list(_css_export_targets(exports)) if requested == "." else []
        elif requested in exports:
            relative = list(_css_export_targets(exports[requested]))
        else:
            relative = []
            for key, value in exports.items():
                prefix, marker, suffix = key.partition("*")
                if (
                    marker
                    and requested.startswith(prefix)
                    and requested.endswith(suffix)
                    and len(requested) >= len(prefix) + len(suffix)
                ):
                    matched = requested[len(prefix) : len(requested) - len(suffix)]
                    relative.extend(
                        target.replace("*", matched) for target in _css_export_targets(value)
                    )
        targets.update(
            target
            for item in relative
            if (target := local_path(provider, item)) in universe.files and within(target, provider)
        )
    return targets


def _admit_workspace_assets(
    universe: Universe, layout: TypeScriptLayout, scan: TypeScriptDependencies
) -> None:
    for path, source in scan.sources.items():
        updated: list[ModuleImport] = []
        for dependency in source.imports:
            clean = clean_specifier(dependency.specifier)
            name = _package_name(clean)
            subpath = clean.removeprefix(name).lstrip("/")
            if (
                not dependency.targets
                and name in layout.providers
                and "." in subpath.rsplit("/", 1)[-1]
                and not subpath.endswith(SOURCE_EXTENSIONS)
                and (assets := _workspace_resource_targets(universe, layout, clean))
            ):
                updated.append(replace(dependency, targets=tuple(sorted(assets))))
            else:
                updated.append(dependency)
        if tuple(updated) != source.imports:
            scan.sources[path] = replace(source, imports=tuple(updated))


def _add_css(
    universe: Universe, graph: Consumption, path: str, layout: TypeScriptLayout
) -> tuple[set[str], set[str], set[str]]:
    targets: set[str] = set()
    public_urls: set[str] = set()
    public_missing: set[str] = set()
    owner = path_owner(path, layout.roots)
    try:
        text = universe.repo.load_text(path)
        for match in _CSS_IMPORT.finditer(re.sub(r"/\*.*?\*/", "", text, flags=re.S)):
            spec = next(part for part in match.groups() if part)
            if spec.startswith(("data:", "http:", "https:", "//", "#")):
                continue
            clean = clean_specifier(spec)
            if clean.startswith("/") and match[2] is not None:
                url = local_path("", clean[1:])
                if url is None or url == ".":
                    graph.problem(path, "unresolved-stylesheet-input", owner)
                    continue
                public_urls.add(url)
                target = file_at(owner, f"public/{url}")
                if target in universe.files:
                    graph.consumes_bytes(path, [target])
                else:
                    public_missing.add(url)
                continue
            target = local_path(parent_of(path), clean)
            if target is not None and target in universe.files:
                targets.add(target)
            elif workspace := _workspace_resource_targets(universe, layout, clean):
                targets.update(workspace)
            elif (
                match[2] is not None
                or clean.startswith((".", "/"))
                or _package_name(clean) in layout.providers
            ):
                graph.problem(path, "unresolved-stylesheet-input", owner)
    except (OSError, UnicodeError, MeizelError):
        graph.problem(path, "invalid-stylesheet", owner)
    graph.consumes(path, targets)
    return targets, public_urls, public_missing


def _add_python(
    universe: Universe,
    graph: Consumption,
    changed: Sequence[str],
    jobs: int | None,
    readers: DependencyReaders,
) -> None:
    paths = universe.files_ending((".py",))
    roots = {
        parent_of(path) for path in universe.files if path.rsplit("/", 1)[-1] == "pyproject.toml"
    }
    roots.add("")
    graph.execution_roots.update(roots)
    for path in paths:
        graph.output[path] = "python"
        owner = path_owner(path, roots)
        graph.consumes(path, [scope_node("py-pins", owner)])
        current = parent_of(path)
        while True:
            conf = file_at(current, "conftest.py")
            if conf in universe.files:
                graph.consumes(path, [conf])
            if not current:
                break
            current = parent_of(current)
    for root in roots:
        pin = scope_node("py-pins", root)
        graph.consumes(
            pin, (path for name in _PY_PINS if (path := file_at(root, name)) in universe.files)
        )
        lock = file_at(root, "uv.lock")
        if lock in universe.files:
            graph.lockfiles[pin].add(lock)
        project = file_at(root, "pyproject.toml")
        if project in universe.files:
            _add_uv_workspace(universe, graph, project, roots)
    reverse = readers.python_edges(universe, changed, jobs)
    if reverse is None:
        graph.problem(".", "invalid-python-source")
    else:
        for path, consumers in reverse.items():
            graph.reverse.setdefault(path, set()).update(consumers)


def _add_python_tests(
    snapshot: DependencySnapshot, graph: Consumption, readers: DependencyReaders, query: ImpactQuery
) -> None:
    if readers.python_tests is None:
        return
    universe = snapshot.universe
    inventory = readers.python_tests(snapshot, query.digests)
    _add_profiles(graph, inventory.profiles)
    for path, facts in inventory.sources.items():
        graph.consumes(path, facts.imports)
        for resource in facts.resources:
            directory = "" if resource == "." else resource
            graph.consumes_bytes(
                path, (entry for entry in universe.files if within(entry, directory))
            )
        if facts.unanchored_sites:
            graph.unanchored_sites[path] = facts.unanchored_sites
    graph.forbidden.update(inventory.forbidden)
    for test, reason in inventory.native_reasons.items():
        graph.native_reasons[test].add(reason)
    graph.pytest_unbounded.update(inventory.unbounded)
    scope = "base" if snapshot.base else "head"
    for index, (files, tests) in enumerate(inventory.closure_groups):
        group = scope_node("pytest-inputs", f"{scope}:{index}")
        graph.consumes_bytes(group, files)
        for test in tests:
            graph.consumes(test, [group])


def _workspace_patterns(workspace: Mapping[str, object]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    members = _strings(workspace.get("members", []))
    exclude = _strings(workspace.get("exclude", []))
    if members is None or exclude is None:
        raise ValueError("invalid uv workspace members")
    return members, exclude


def _add_uv_workspace(universe: Universe, graph: Consumption, path: str, roots: set[str]) -> None:
    root = parent_of(path)
    try:
        document = object_mapping(tomllib.loads(universe.repo.load_text(path)))
        tool = document.get("tool")
        uv = tool.get("uv") if is_mapping(tool) else None
        workspace = uv.get("workspace") if is_mapping(uv) else None
        if workspace is None:
            return
        if not is_mapping(workspace):
            graph.problem(path, "invalid-python-layout", root)
            return
        members, exclude = _workspace_patterns(workspace)
        for member in roots - {root}:
            relative = member[len(root) + bool(root) :]
            if (
                within(member, root)
                and _within_patterns(relative, members)
                and not _within_patterns(relative, exclude)
            ):
                graph.consumes(scope_node("py-pins", member), [scope_node("py-pins", root)])
    except (OSError, UnicodeError, ValueError, MeizelError):
        graph.problem(path, "invalid-python-layout", root)


def _matches(path: str, declared: str) -> bool:
    return path.startswith(declared) if declared.endswith("/") else path == declared


def _add_contracts(snapshot: DependencySnapshot, graph: Consumption, policy: Policy) -> None:
    if not policy.contract_edges:
        return
    files = snapshot.universe.files
    forward = graph.forward_inputs()
    for index, edge in enumerate(policy.contract_edges):
        marker = scope_node("contract", f"{'base' if snapshot.base else 'head'}:{index}")
        for declared in edge.inputs:
            graph.contract_paths.add((declared, True))
            inputs = [path for path in files if _matches(path, declared)]
            graph.consumes_bytes(marker, inputs)
            graph.consumes(
                marker,
                (
                    pin
                    for path in inputs
                    for pin in forward.get(path, ())
                    if pin.startswith(("\0py-pins:", "\0ts-pins:"))
                ),
            )
        for declared in edge.consumers:
            graph.contract_paths.add((declared, False))
            for consumer in snapshot.tracked:
                if _matches(consumer, declared):
                    graph.consumes(consumer, [marker])


def _validate_contracts(
    graph: Consumption, head: DependencySnapshot, base: DependencySnapshot | None
) -> None:
    snapshots = (head,) if base is None else (head, base)
    for declared, is_input in graph.contract_paths:
        if any(_matches(path, declared) for snapshot in snapshots for path in snapshot.unavailable):
            graph.problem(declared, "unavailable-contract-path")
        if not any(
            _matches(path, declared)
            for snapshot in snapshots
            for path in (snapshot.universe.files if is_input else snapshot.tracked)
        ):
            graph.problem(declared, "missing-contract-path")


def _read_dependency_policy(snapshot: DependencySnapshot) -> tuple[Policy, bool]:
    if POLICY not in snapshot.universe.files:
        return Policy(), False
    try:
        text = snapshot.universe.repo.load_text(POLICY)
        policy, problems = (parse_snapshot if snapshot.base else parse)(text)
        return policy, bool(problems)
    except (OSError, UnicodeError, MeizelError):
        return Policy(), True


def _record_snapshot(
    snapshot: DependencySnapshot,
    graph: Consumption,
    policy: Policy,
    query: ImpactQuery,
    scan_languages: set[str],
    readers: DependencyReaders,
) -> None:
    universe = snapshot.universe
    enabled = readers.enabled(policy) & scan_languages
    graph.available.update(universe.files | snapshot.directory_links)
    graph.global_files.update(policy.names("test-graph", "global-files"))
    graph.global_prefixes.update(policy.names("test-graph", "global-prefixes"))
    scan_query = replace(query, digests=None, use_cache=False) if snapshot.base else query
    if (
        "typescript" in enabled
        and scan_query.use_cache
        and scan_query.digests is None
        and readers.snapshot_digests is not None
    ):
        with suppress(OSError, UnicodeError, MeizelError):
            scan_query = replace(scan_query, digests=readers.snapshot_digests(snapshot))
    if "python" in enabled:
        _add_python(universe, graph, query.changed, query.jobs, readers)
        if query.include_tests:
            _add_python_tests(snapshot, graph, readers, scan_query)
    if "typescript" in enabled:
        _add_typescript(universe, graph, policy, readers, scan_query)
    _add_contracts(snapshot, graph, policy)
    for path in snapshot.unavailable | (snapshot.directory_links & set(query.changed)):
        graph.problem(path, "unavailable-snapshot-path", path_owner(path, graph.execution_roots))


def dependency_graph(
    head: DependencySnapshot,
    base: DependencySnapshot | None,
    query: ImpactQuery,
    readers: DependencyReaders,
) -> tuple[Consumption, Consumption, set[str]]:
    graph = Consumption()
    head_policy, invalid = _read_dependency_policy(head)
    if invalid:
        graph.problem(POLICY, "invalid-policy")
    head_enabled = readers.enabled(head_policy)
    language = query.language
    if language not in head_enabled and language != "all":
        graph.problem(POLICY, "language-disabled")
    base_policy = Policy()
    if base is not None:
        base_policy, invalid = _read_dependency_policy(base)
        if invalid:
            graph.problem(POLICY, "invalid-policy")
    scan_languages = (
        {"python", "typescript"}
        if (language == "all" or head_policy.contract_edges or base_policy.contract_edges)
        else {language}
    )
    _record_snapshot(head, graph, head_policy, query, scan_languages, readers)
    _attach_runner_inputs(graph, graph.profiles)
    head_graph = _head_projection(graph)
    if base is not None:
        old_profiles = len(graph.profiles)
        _record_snapshot(base, graph, base_policy, query, scan_languages, readers)
        _attach_runner_inputs(graph, graph.profiles[old_profiles:])
    if query.base_requested and base is None:
        graph.problem(".", "base-unavailable")
    _validate_contracts(graph, head, base)
    return graph, head_graph, head_enabled if language == "all" else {language} & head_enabled


def _head_projection(graph: Consumption) -> Consumption:
    return Consumption(
        output=dict(graph.output),
        projects=set(graph.projects),
        profiles=list(graph.profiles),
        native_reasons={p: set(reasons) for p, reasons in graph.native_reasons.items()},
        opaque=dict(graph.opaque),
        pytest_unbounded=dict(graph.pytest_unbounded),
        ts_facts=dict(graph.ts_facts),
    )


def affected_paths(
    graph: Consumption,
    changed: Sequence[str],
    listing: Iterable[str] = (),
    *,
    include_affected: bool = True,
) -> tuple[set[str], tuple[str, ...], bool, tuple[Issue, ...]]:
    seeds: set[str] = set(changed)
    for target in changed:
        members = {path for path in graph.available if within(path, target)}
        if members:
            seeds.update(members)
        elif (
            target not in graph.global_files
            and Issue(target, "unavailable-snapshot-path") not in graph.problems
        ):
            graph.problem(target, "unknown-changed-path", path_owner(target, graph.execution_roots))

    affected = graph.reachable(seeds) if include_affected else set()
    global_change = bool(seeds & graph.global_files) or any(
        path.startswith(tuple(graph.global_prefixes)) for path in seeds
    )
    # Speculative reachability selects unbounded consumers without widening structural fallback.
    requested = (
        graph.available
        if global_change
        else graph.reachable(seeds, include_dynamic=False) | set(listing)
    )
    problems = graph.relevant_problems(requested, include_inputs=False)
    if not global_change:
        for issue, owners in graph.relevant_problems(seeds, include_inputs=True).items():
            problems.setdefault(issue, set()).update(owners)
    scopes = {scope for relevant in problems.values() for scope in relevant}
    if "." in scopes:
        scopes = {"."}
        if include_affected:
            affected |= graph.reachable(graph.available)
    elif scopes and include_affected:
        affected |= graph.reachable(
            {path for path in graph.available if not scopes.isdisjoint(graph.local_scopes(path))}
        )
    return affected, tuple(sorted(scopes)), global_change, tuple(sorted(problems))


def impacted_files(
    head: DependencySnapshot,
    base: DependencySnapshot | None,
    query: ImpactQuery,
    readers: DependencyReaders,
) -> ImpactedFiles:
    if not query.changed:
        return ImpactedFiles("SKIP", "no-changes")
    graph, head_graph, selected = dependency_graph(head, base, query, readers)
    affected, scopes, global_change, diagnostics = affected_paths(graph, query.changed)
    if global_change:
        affected.update(head_graph.output)
        affected.update(scope_node("project", config) for config in head_graph.projects)
    head_output, head_projects = head_graph.output, head_graph.projects
    physical = {contextual_source(path) or path for path in affected}
    files = tuple(sorted(path for path in physical if head_output.get(path) in selected))
    projects = tuple(
        sorted(
            config
            for config in head_projects
            if scope_node("project", config) in affected and "typescript" in selected
        )
    )
    decision = "FULL" if scopes else "SELECTED"
    reason = (
        "incomplete-dependencies"
        if scopes
        else "affected"
        if files or projects
        else "no-affected-files"
    )
    return ImpactedFiles(
        decision,
        reason,
        files,
        projects,
        diagnostics,
        scopes,
    )
