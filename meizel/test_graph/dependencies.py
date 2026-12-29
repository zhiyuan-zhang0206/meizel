"""Snapshot-local file consumption shared by impact projections."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from meizel.allowances import POLICY, Policy, parse, parse_snapshot
from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe, parent_of
from meizel.source_text import is_mapping, is_object_list, object_mapping, object_of

_TS_LOCKS = ("pnpm-lock.yaml", "package-lock.json", "npm-shrinkwrap.json")
_PY_PINS = ("pyproject.toml", "pytest.ini", "uv.lock", "setup.cfg", "setup.py", ".python-version")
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
_REQUIREMENT_OPTION = re.compile(r"^(-r|--requirement|-c|--constraint|-e|--editable)(?:\s+|=)(.+)$")


SOURCE_EXTENSIONS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs")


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


@dataclass(frozen=True, slots=True)
class TypeScriptDependencies:
    sources: dict[str, SourceDependencies] = field(default_factory=dict[str, SourceDependencies])
    projects: dict[str, CompilerProject] = field(default_factory=dict[str, CompilerProject])
    problems: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])


def is_project(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("tsconfig") and name.endswith(".json")


@dataclass(frozen=True, slots=True)
class DependencyReaders:
    enabled: Callable[[Policy], set[str]]
    python_edges: Callable[[Universe, Sequence[str], int | None], dict[str, set[str]] | None]
    typescript: Callable[[Universe, tuple[str, ...], Policy], TypeScriptDependencies]


@dataclass(frozen=True, slots=True)
class ImpactQuery:
    changed: Sequence[str]
    language: str
    jobs: int | None
    base_requested: bool


@dataclass(frozen=True, slots=True)
class DependencySnapshot:
    universe: Universe
    tracked: frozenset[str]
    unavailable: frozenset[str]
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

    def problem(self, path: str, code: str, scope: str = "") -> None:
        self.problems[Issue(path, code)].add(scope)

    def reachable(self, seeds: set[str]) -> set[str]:
        reached = set(seeds)
        pending = deque(seeds)
        while pending:
            for consumer in self.reverse.get(pending.popleft(), set()) - reached:
                reached.add(consumer)
                pending.append(consumer)
        return reached


def _within(path: str, directory: str) -> bool:
    return not directory or path == directory or path.startswith(directory + "/")


def _owner(path: str, roots: Iterable[str]) -> str:
    return max((root for root in roots if _within(path, root)), key=len, default="")


def _node(kind: str, path: str) -> str:
    # Git paths cannot contain a NUL, so collection nodes cannot shadow source files.
    return f"\0{kind}:{path}"


def _file(directory: str, name: str) -> str:
    return f"{directory}/{name}" if directory else name


def _local_path(directory: str, target: str) -> str | None:
    if target.startswith("/") or "\\" in target:
        return None
    path = posixpath.normpath(_file(directory, target))
    return path if path != ".." and not path.startswith("../") else None


def _requirements(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("requirements") and name.endswith(".txt")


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
    workspaces: dict[str, dict[str, tuple[str, ...]]] = field(
        default_factory=dict[str, dict[str, tuple[str, ...]]]
    )
    roots: set[str] = field(default_factory=set[str])

    def dependencies(self, package: str) -> dict[str, object]:
        result: dict[str, object] = {}
        manifest = self.packages.get(package, {})
        for kind in _TS_DEPENDENCIES:
            section = manifest.get(kind)
            if is_mapping(section):
                result.update(section)
        return result

    def declared_dependencies(self, owner: str) -> dict[str, object]:
        declared = self.dependencies(owner)
        for root in self.installations(owner) - {owner}:
            declared.update(self.dependencies(root))
        return declared

    def installations(self, owner: str) -> set[str]:
        return {
            root
            for root, manifests in self.workspaces.items()
            if _within(owner, root)
            and any(
                root == owner or _within_patterns(owner[len(root) + bool(root) :], patterns)
                for patterns in manifests.values()
            )
        }


def _npm_members(manifest: Mapping[str, object]) -> tuple[str, ...] | None:
    patterns = manifest.get("workspaces")
    if is_mapping(patterns):
        patterns = patterns.get("packages")
    if patterns is None:
        return None
    members = _strings(patterns)
    if members is None:
        raise ValueError("invalid npm workspace packages")
    return members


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


def _read_install(
    universe: Universe, layout: TypeScriptLayout, path: str, root: str, name: str
) -> None:
    if root not in layout.workspaces:
        return
    if name == "pnpm-lock.yaml":
        layout.installs[path] = _pnpm_importers(universe.repo.load_text(path))
    else:
        lock = _read_manifest(universe, path)
        members = lock.get("packages")
        layout.installs[path] = frozenset(members) if is_mapping(members) else frozenset()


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
                members = _npm_members(manifest)
                if members is not None:
                    layout.workspaces.setdefault(root, {})[path] = members
                pnpm = manifest.get("pnpm")
                patches = pnpm.get("patchedDependencies") if is_mapping(pnpm) else None
                if is_mapping(patches):
                    layout.patches[root].update(
                        value for value in patches.values() if isinstance(value, str)
                    )
            elif name == "pnpm-workspace.yaml":
                text = universe.repo.load_text(path)
                layout.workspaces.setdefault(root, {})[path] = _pnpm_members(text)
                layout.patches[root].update(_pnpm_patches(text))
            elif name in _TS_LOCKS:
                layout.roots.add(root)
            elif is_project(path):
                project_roots.add(root)
        except (OSError, UnicodeError, ValueError, MeizelError):
            graph.problem(path, "invalid-typescript-layout", root)
    for root, manifests in layout.workspaces.items():
        layout.roots.add(root)
        for path, patterns in manifests.items():
            if any(
                not p or p.startswith("/") or any(char in p for char in "[]{}\\") for p in patterns
            ):
                graph.problem(path, "invalid-typescript-layout", root)
    for root, manifest in layout.packages.items():
        if (
            not root
            or root in explicit
            or layout.installations(root)
            or any(_within(project, root) for project in project_roots)
            or any(
                key in manifest
                for key in ("scripts", "main", "exports", "types", *_TS_DEPENDENCIES)
            )
        ):
            layout.roots.add(root)
    for root in sorted(project_roots, key=len):
        if not any(_within(root, package) for package in layout.roots):
            layout.roots.add(root)
    for root in layout.workspaces:
        for name in _TS_LOCKS:
            if (path := _file(root, name)) not in universe.files:
                continue
            try:
                _read_install(universe, layout, path, root, name)
            except (OSError, UnicodeError, ValueError, MeizelError):
                graph.problem(path, "invalid-typescript-layout", root)
    return layout


def _package_pins(
    graph: Consumption, universe: Universe, layout: TypeScriptLayout, owner: str
) -> None:
    workspaces = layout.installations(owner)
    local_locks = {_file(owner, lock) for lock in _TS_LOCKS} & universe.files
    pins = {_file(owner, "package.json"), _file(owner, ".npmrc"), ".npmrc", *local_locks}
    for root in workspaces:
        pins.update(layout.workspaces[root])
        for lock in _TS_LOCKS:
            path = _file(root, lock)
            if path not in universe.files or root == owner:
                continue
            members = layout.installs.get(path, frozenset())
            relative = owner[len(root) + bool(root) :]
            if not local_locks or relative in members:
                pins.update((path, _file(root, "package.json"), _file(root, ".npmrc")))
                if relative not in members:
                    graph.problem(path, "unverified-workspace-lock", owner)
    for root in workspaces | {owner}:
        if (
            root != owner
            and local_locks
            and not any(_file(root, lock) in pins for lock in _TS_LOCKS)
        ):
            continue
        for patch in layout.patches.get(root, ()):
            target = _local_path(root, patch)
            if target is not None and target in universe.files:
                pins.add(target)
            else:
                graph.problem(_file(root, "package.json"), "invalid-typescript-patch", owner)
    graph.consumes(_node("ts-pins", owner), pins & universe.files)


def _add_typescript(
    universe: Universe, graph: Consumption, policy: Policy, readers: DependencyReaders
) -> None:
    layout = _typescript_layout(universe, graph, policy)
    paths = universe.files_ending(SOURCE_EXTENSIONS)
    scan = readers.typescript(universe, paths, policy)
    owners = {path: _owner(path, layout.roots) for path in paths}
    packages = set(owners.values()) | layout.roots
    graph.execution_roots.update(packages)
    for owner in packages:
        _package_pins(graph, universe, layout, owner)
    for path, owner in owners.items():
        graph.output[path] = "typescript"
        graph.consumes(path, [_node("ts-pins", owner)])
        graph.consumes(_node("ts-contents", owner), [path])
    for path, code in scan.problems:
        graph.problem(path, code, _owner(path, layout.roots))
    for path in universe.files_ending((".css",)):
        _add_css(universe, graph, path, layout)
    import_providers = _add_ts_imports(graph, layout, owners, scan)
    _add_workspace_dependencies(graph, layout, packages, import_providers)
    for config, project in scan.projects.items():
        graph.projects.add(config)
        marker = _node("project", config)
        graph.consumes(marker, (*project.sources, config))
        graph.consumes(marker, (_node("project", ref) for ref in project.references))
        graph.consumes(config, project.inputs)
        for source in project.sources:
            if source in owners:
                graph.consumes(source, [config])
        owner = _owner(config, layout.roots)
        graph.consumes(marker, [_node("ts-pins", owner)])
        for ref in project.references:
            target = _owner(ref, layout.roots)
            if owner != target:
                graph.consumes(_node("ts-pins", owner), [_node("ts-pins", target)])


def _add_ts_imports(
    graph: Consumption,
    layout: TypeScriptLayout,
    owners: Mapping[str, str],
    scan: TypeScriptDependencies,
) -> dict[str, set[str]]:
    import_providers: dict[str, set[str]] = defaultdict(set)
    for src, facts in scan.sources.items():
        owner = owners[src]
        declared = layout.declared_dependencies(owner)
        if facts.config is not None:
            graph.consumes(src, [facts.config])
        if facts.dynamic:
            graph.problem(src, "dynamic-import")
        for dependency in facts.imports:
            spec = dependency.specifier
            clean = re.split(r"[?#]", spec[1:] if spec.startswith("#") else spec, maxsplit=1)[0]
            clean = "#" + clean if spec.startswith("#") else clean
            name = _package_name(clean)
            suffix = spec[len(clean) :]
            if suffix and suffix not in ("?raw", "?url"):
                graph.problem(src, "unknown-typescript-loader")
            if dependency.targets:
                graph.consumes(src, dependency.targets)
                for target in dependency.targets:
                    provider = _owner(target, layout.roots)
                    if provider != owner:
                        import_providers[owner].add(provider)
                        graph.consumes(_node("ts-pins", owner), [_node("ts-pins", provider)])
            elif name not in _NODE_BUILTINS and not spec.startswith("node:"):
                if dependency.local or name not in declared:
                    providers = layout.providers.get(name, set())
                    target = _local_path(parent_of(src), clean) if clean.startswith(".") else None
                    scope = (
                        next(iter(providers))
                        if len(providers) == 1
                        else (_owner(target, layout.roots) if target is not None else "")
                    )
                    graph.problem(src, "unresolved-typescript-import", scope)
                    if scope and scope != owner:
                        graph.problem(src, "unresolved-typescript-import", owner)
                    for provider in providers:
                        graph.consumes(
                            src, [_node("ts-contents", provider), _node("ts-pins", provider)]
                        )
    return import_providers


def _add_workspace_dependencies(
    graph: Consumption,
    layout: TypeScriptLayout,
    packages: set[str],
    import_providers: Mapping[str, set[str]],
) -> None:
    for owner in packages:
        for name, version in layout.dependencies(owner).items():
            providers = layout.providers.get(name, set())
            if isinstance(version, str) and version.startswith(("file:", "link:")):
                target = _local_path(owner, version.split(":", 1)[1])
                if target in layout.packages:
                    providers = {target}
                else:
                    graph.problem(_file(owner, "package.json"), "invalid-typescript-layout", owner)
            if not providers and isinstance(version, str) and version.startswith("workspace:"):
                graph.problem(_file(owner, "package.json"), "invalid-typescript-layout", owner)
            for provider in providers - {owner}:
                graph.consumes(_node("ts-pins", owner), [_node("ts-pins", provider)])
                if provider not in import_providers.get(owner, set()):
                    graph.consumes(_node("ts-pins", owner), [_node("ts-contents", provider)])


def _add_css(universe: Universe, graph: Consumption, path: str, layout: TypeScriptLayout) -> None:
    try:
        text = universe.repo.load_text(path)
        for match in _CSS_IMPORT.finditer(re.sub(r"/\*.*?\*/", "", text, flags=re.S)):
            spec = next(part for part in match.groups() if part)
            if spec.startswith(("data:", "http:", "https:", "//", "#")):
                continue
            clean = re.split(r"[?#]", spec, maxsplit=1)[0]
            target = _local_path(parent_of(path), clean)
            if target is not None and target in universe.files:
                graph.consumes(path, [target])
            elif _package_name(clean) not in layout.declared_dependencies(
                _owner(path, layout.roots)
            ):
                graph.problem(path, "unresolved-stylesheet-input")
    except (OSError, UnicodeError, MeizelError):
        graph.problem(path, "invalid-stylesheet")


def _add_requirements(
    universe: Universe, graph: Consumption, path: str, root: str, seen: set[str]
) -> None:
    if path in seen:
        return
    seen.add(path)
    try:
        lines = universe.repo.load_text(path).splitlines()
    except (OSError, UnicodeError, MeizelError):
        graph.problem(path, "invalid-requirements", root)
        return
    for line in lines:
        match = _REQUIREMENT_OPTION.match(line.partition("#")[0].strip())
        if match is None:
            continue
        target = _local_path(parent_of(path), match[2].strip().strip("\"'"))
        if target == ".":
            target = ""
        if target is not None and target in universe.files:
            graph.consumes(path, [target])
            if match[1] not in ("-e", "--editable"):
                _add_requirements(universe, graph, target, root, seen)
        elif target is not None and (target in universe.dirs or not target):
            graph.consumes(path, [_node("py-contents", target)])
            graph.consumes(path, [_node("py-pins", target)])
        else:
            graph.problem(path, "unresolved-requirements-input", root)


def _add_python(
    universe: Universe,
    graph: Consumption,
    changed: Sequence[str],
    jobs: int | None,
    readers: DependencyReaders,
) -> None:
    paths = universe.files_ending((".py",))
    pins = {
        path
        for path in universe.files
        if path.rsplit("/", 1)[-1] in _PY_PINS or _requirements(path)
    }
    roots = {parent_of(path) for path in pins}
    graph.execution_roots.update(roots)
    requirements_seen: set[str] = set()
    for path in paths:
        graph.output[path] = "python"
        owner = _owner(path, roots)
        graph.consumes(path, [_node("py-pins", owner)])
        current = parent_of(path)
        while True:
            conf = _file(current, "conftest.py")
            if conf in universe.files:
                graph.consumes(path, [conf])
            graph.consumes(_node("py-contents", current), [path])
            if not current:
                break
            current = parent_of(current)
    for path in pins:
        root = parent_of(path)
        graph.consumes(_node("py-pins", root), [path])
        if _requirements(path):
            _add_requirements(universe, graph, path, root, requirements_seen)
        elif path.endswith("pyproject.toml"):
            _add_uv_workspace(universe, graph, path, roots)
    reverse = readers.python_edges(universe, changed, jobs)
    if reverse is None:
        graph.problem(".", "invalid-python-source")
    else:
        for path, consumers in reverse.items():
            graph.reverse.setdefault(path, set()).update(consumers)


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
                _within(member, root)
                and _within_patterns(relative, members)
                and not _within_patterns(relative, exclude)
            ):
                graph.consumes(_node("py-pins", member), [_node("py-pins", root)])
    except (OSError, UnicodeError, ValueError, MeizelError):
        graph.problem(path, "invalid-python-layout", root)


def _matches(path: str, declared: str) -> bool:
    return path.startswith(declared) if declared.endswith("/") else path == declared


def _add_contracts(snapshot: DependencySnapshot, graph: Consumption, policy: Policy) -> None:
    files = snapshot.universe.files
    for index, edge in enumerate(policy.contract_edges):
        marker = _node("contract", f"{'base' if snapshot.base else 'head'}:{index}")
        for declared in edge.inputs:
            graph.contract_paths.add((declared, True))
            graph.consumes(marker, (path for path in files if _matches(path, declared)))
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


def read_dependency_policy(snapshot: DependencySnapshot) -> tuple[Policy, bool]:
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
    graph.available.update(universe.files)
    graph.global_files.update(policy.names("test-graph", "global-files"))
    graph.global_prefixes.update(policy.names("test-graph", "global-prefixes"))
    if "python" in enabled:
        _add_python(universe, graph, query.changed, query.jobs, readers)
    if "typescript" in enabled:
        _add_typescript(universe, graph, policy, readers)
    _add_contracts(snapshot, graph, policy)
    for path in snapshot.unavailable:
        graph.problem(path, "unavailable-snapshot-path")


def impacted_files(
    head: DependencySnapshot,
    base: DependencySnapshot | None,
    query: ImpactQuery,
    readers: DependencyReaders,
) -> ImpactedFiles:
    changed, language = query.changed, query.language
    if not changed:
        return ImpactedFiles("SKIP", "no-changes")
    graph = Consumption()
    head_policy, invalid = read_dependency_policy(head)
    if invalid:
        graph.problem(POLICY, "invalid-policy")
    head_enabled = readers.enabled(head_policy)
    if language not in head_enabled and language != "all":
        graph.problem(POLICY, "language-disabled")
    base_policy = Policy()
    if base is not None:
        base_policy, invalid = read_dependency_policy(base)
        if invalid:
            graph.problem(POLICY, "invalid-policy")
    scan_languages = (
        {"python", "typescript"}
        if (language == "all" or head_policy.contract_edges or base_policy.contract_edges)
        else {language}
    )
    _record_snapshot(head, graph, head_policy, query, scan_languages, readers)
    head_output, head_projects = dict(graph.output), set(graph.projects)
    if base is not None:
        _record_snapshot(base, graph, base_policy, query, scan_languages, readers)
    if query.base_requested and base is None:
        graph.problem(".", "base-unavailable")
    _validate_contracts(graph, head, base)
    seeds: set[str] = set(changed)
    for target in changed:
        members = {path for path in graph.available if _within(path, target)}
        if members:
            seeds.update(members)
        elif target not in graph.global_files:
            graph.problem(target, "unknown-changed-path", _owner(target, graph.execution_roots))

    affected = graph.reachable(seeds)
    scopes = {scope for problems in graph.problems.values() for scope in problems}
    if scopes:
        scopes = {
            scope
            for scope in scopes
            if not any(other != scope and _within(scope, other) for other in scopes)
        }
        affected |= graph.reachable(
            {path for path in graph.available if any(_within(path, scope) for scope in scopes)}
        )
    if seeds & graph.global_files or any(
        path.startswith(tuple(graph.global_prefixes)) for path in seeds
    ):
        affected.update(head_output)
        affected.update(_node("project", config) for config in head_projects)
    selected = head_enabled if language == "all" else {language} & head_enabled
    files = tuple(sorted(path for path in affected if head_output.get(path) in selected))
    projects = tuple(
        sorted(
            config
            for config in head_projects
            if _node("project", config) in affected and "typescript" in selected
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
        tuple(sorted(graph.problems)),
        tuple(sorted(scope or "." for scope in scopes)),
    )
