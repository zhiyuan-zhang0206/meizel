"""Project the consumption graph onto native runner inventories."""

from __future__ import annotations

import posixpath
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe, parent_of
from meizel.test_graph.cache_key import CachePolicy
from meizel.test_graph.closure import InputClosure, input_closure_groups
from meizel.test_graph.dependencies import (
    Consumption,
    DependencyReaders,
    DependencySnapshot,
    ImpactQuery,
    Issue,
    PythonTestInputs,
    RunnerProfile,
    affected_paths,
    dependency_graph,
    input_paths,
    runner_profile_node,
)
from meizel.test_graph.dependency_paths import (
    input_file,
    local_path,
    path_owner,
    scope_node,
)
from meizel.test_graph.lanes import derive_test_lanes
from meizel.test_graph.model import TestGraphState
from meizel.test_graph.pytest_collection import candidate_test_files, collectable_from_ini
from meizel.test_graph.runner_outcomes import (
    ParsedReports,
    RunAssessment,
    evaluate_outcomes,
    parse_reports,
)

__all__ = [
    "ParsedReports",
    "PreparedRun",
    "RunAssessment",
    "RunIssue",
    "RunRequest",
    "TestQuery",
    "evaluate_outcomes",
    "parse_reports",
    "prepare_run",
    "python_test_inputs",
    "query_tests",
]


@dataclass(frozen=True, slots=True)
class TestQuery:
    decision: str
    reason: str
    tests: tuple[str, ...]
    native: Mapping[str, str]
    diagnostics: tuple[Issue, ...]
    full_scopes: tuple[str, ...]


@dataclass(frozen=True, order=True, slots=True)
class RunIssue:
    code: str
    path: str
    scope: str


@dataclass(frozen=True, slots=True)
class RunRequest:
    runner: str
    package: str | None
    config: str | None


@dataclass(frozen=True, slots=True)
class PreparedRun:
    package: str
    config: str | None
    tests: Mapping[str, str | None]
    inputs: Mapping[str, InputClosure]
    forbidden: Mapping[str, str]
    digests: Mapping[str, str]
    lockfiles: frozenset[str]
    issues: tuple[RunIssue, ...]
    unanchored_sites: Mapping[str, tuple[tuple[int, str], ...]]


def python_test_inputs(universe: Universe, state: TestGraphState) -> PythonTestInputs:
    """Recover scoped pytest inventories without changing legacy root collection."""
    checkout = state.checkout
    candidates = candidate_test_files(checkout.python_files, checkout.graph.excluded_prefixes)
    packages = {
        parent_of(p) for p in universe.files if p.rsplit("/", 1)[-1] == "pyproject.toml"
    } | {""}
    grouped: dict[str, list[str]] = defaultdict(list)
    for path in candidates:
        package = path_owner(path, packages)
        if package or path in checkout.collectable:
            grouped[package].append(path)
    profiles: list[RunnerProfile] = []
    all_tests: set[str] = set()
    for package in sorted(packages):
        prefix = f"{package}/" if package else ""
        ini, toml = f"{prefix}pytest.ini", f"{prefix}pyproject.toml"
        config = ini if ini in universe.files else toml if toml in universe.files else None
        files = grouped[package]
        if package and config == ini:
            relative = [path.removeprefix(prefix) for path in files]
            files = sorted(
                prefix + path
                for path in collectable_from_ini(relative, universe.repo.load_text(ini))
            )
        if not files:
            continue
        all_tests.update(files)
        profiles.append(
            RunnerProfile(
                "pytest",
                package,
                config,
                tuple(sorted(files)),
                (config,) if config else (),
                None,
            )
        )
    suite = replace(checkout, collectable=frozenset(all_tests))
    lanes = derive_test_lanes(suite, state.facts)
    reasons = dict(lanes.reasons)
    forbidden: dict[str, str] = {}
    policy = CachePolicy.from_policy_text(universe.repo.load_text("meizel.policy.toml", default=""))
    for test in all_tests - lanes.native:
        raw = state.facts.get(test)
        if raw is not None and (markers := sorted(set(raw.markers) & policy.uncacheable_markers)):
            forbidden[test] = f"marker:{markers[0]}"
    groups, unbounded = input_closure_groups(suite, state.facts)
    return PythonTestInputs(tuple(profiles), reasons, forbidden, groups, unbounded, state.facts)


def _is_profile_enabled(profile: RunnerProfile, languages: set[str]) -> bool:
    return ("python" if profile.runner == "pytest" else "typescript") in languages


def _native_reason(reasons: set[str]) -> str | None:
    return "native-path" if "native-path" in reasons else min(reasons, default=None)


def _inherited_native_reasons(graph: Consumption, view: Consumption) -> dict[str, str]:
    sources: dict[str, list[str]] = defaultdict(list)
    for source, facts in view.ts_facts.items():
        if facts.native_reasons:
            sources[min(facts.native_reasons)].append(source)
    inherited: dict[str, str] = {}
    for reason, pending in sorted(sources.items()):
        while pending:
            path = pending.pop()
            if path in inherited:
                continue
            inherited[path] = reason
            pending.extend(graph.reverse.get(path, ()))
    return inherited


def query_tests(
    head: DependencySnapshot,
    base: DependencySnapshot | None,
    query: ImpactQuery,
    readers: DependencyReaders,
    *,
    listing: bool,
) -> TestQuery:
    if not listing and not query.changed:
        return TestQuery("SKIP", "no-changes", (), {}, (), ())
    graph, head_view, languages = dependency_graph(head, base, query, readers)
    profiles = [
        profile for profile in head_view.profiles if _is_profile_enabled(profile, languages)
    ]
    tests = {path for profile in profiles for path in profile.files}
    for profile in profiles:
        if profile.incomplete_reason is not None:
            graph.problem(
                profile.config or profile.package or ".", profile.incomplete_reason, profile.package
            )
    listed = tests | {runner_profile_node(profile) for profile in profiles} if listing else set()
    affected, scopes, global_change, diagnostics = affected_paths(
        graph, query.changed, listed, include_affected=not listing
    )
    # Dynamic imports already consume every admitted input in their package scope.
    opaque = (
        set()
        if listing
        else graph.consumers_of(
            {
                path
                for path, reason in head_view.opaque.items()
                if not reason.startswith("dynamic-import:")
            },
            include_dynamic=False,
        )
    )
    inherited = _inherited_native_reasons(graph, head_view)
    native: dict[str, str] = {}
    selected: list[str] = []
    for test in sorted(tests):
        reasons = set(head_view.native_reasons.get(test, ()))
        if test in inherited:
            reasons.add(inherited[test])
        if (native_reason := _native_reason(reasons)) is not None:
            native[test] = native_reason
        if (
            listing
            or global_change
            or test in affected
            or test in head_view.pytest_unbounded
            or test in opaque
        ):
            selected.append(test)
    decision = "FULL" if scopes else "SELECTED"
    reason = (
        "incomplete-dependencies" if scopes else "affected" if selected else "no-affected-tests"
    )
    return TestQuery(decision, reason, tuple(selected), native, diagnostics, scopes)


def _run_profiles(
    profiles: Sequence[RunnerProfile],
    request: RunRequest,
) -> tuple[list[RunnerProfile], str, str | None, str | None]:
    candidates = [p for p in profiles if p.runner == request.runner]
    packages = sorted({p.package for p in candidates})
    package = (
        request.package
        if request.package is not None
        else packages[0]
        if len(packages) == 1
        else ""
    )
    if request.package is None and len(packages) > 1:
        return candidates, package, None, "ambiguous-package"
    at_root = [p for p in candidates if p.package == package]
    if request.config is not None:
        config = local_path(package, request.config)
        matches = [p for p in at_root if p.config == config]
        return matches, package, config, None if len(matches) == 1 else "unknown-runner-config"
    if len(at_root) <= 1:
        return at_root, package, at_root[0].config if at_root else None, None
    standard = [
        p
        for p in at_root
        if p.config is not None
        and posixpath.basename(p.config).startswith(("vitest.config.", "vite.config."))
    ]
    if len(standard) == 1:
        return standard, package, standard[0].config, None
    return at_root, package, None, "ambiguous-runner-config"


def _run_closures(
    graph: Consumption,
    profiles: Sequence[RunnerProfile],
    digests: Mapping[str, str],
) -> tuple[dict[str, str | None], dict[str, InputClosure]]:
    forward = graph.forward_inputs()
    tests: dict[str, str | None] = {}
    closures: dict[str, InputClosure] = {}
    pins = set(digests) & graph.global_files
    pins.update(path for path in digests if path.startswith(tuple(graph.global_prefixes)))
    for profile in profiles:
        for test in profile.files:
            # An unselected profile's setup and native classification do not govern this invocation.
            direct = {path for path in forward.get(test, ()) if not path.startswith("\0runner:")}
            paths = input_paths(forward, test, direct | {runner_profile_node(profile)})
            sources = set(profile.native_reasons)
            path_reasons = graph.native_reasons.get(test, set())
            if profile.runner == "pytest":
                sources.update(path_reasons)
            elif "native-path" in path_reasons:
                sources.add("native-path")
            for path in paths:
                if (facts := graph.ts_facts.get(path)) is not None:
                    sources.update(facts.native_reasons)
            if test in tests:
                sources.add("overlapping-runner-profiles")
            tests[test] = _native_reason(sources)
            if profile.runner == "pytest":
                reason = graph.pytest_unbounded.get(test)
            else:
                reason = graph.opaque.get(test) or min(
                    (graph.opaque[path] for path in paths if path in graph.opaque), default=None
                )
            files = {input_file(path) for path in paths} & digests.keys()
            closures[test] = InputClosure(frozenset(files | pins), reason)
    return tests, closures


def prepare_run(
    head: DependencySnapshot,
    readers: DependencyReaders,
    request: RunRequest,
    digests: Mapping[str, str],
    *,
    use_cache: bool = True,
) -> PreparedRun:
    query = ImpactQuery(
        (),
        "python" if request.runner == "pytest" else "typescript",
        None,
        base_requested=False,
        include_tests=True,
        package=request.package,
        config=request.config,
        use_cache=use_cache,
        digests=digests,
    )
    graph, _, _ = dependency_graph(head, None, query, readers)
    profiles, package, config, error = _run_profiles(graph.profiles, request)
    relevant = graph.relevant_problems(
        {path for profile in profiles for path in (*profile.files, runner_profile_node(profile))},
        include_inputs=True,
    )
    issues = {
        RunIssue(issue.code, issue.path, scope)
        for issue, scopes in relevant.items()
        for scope in scopes
    }
    if error is not None:
        issues.add(RunIssue(error, config or ".", package or "."))
    if not profiles and request.package and error is None:
        issues.add(RunIssue("unknown-package", ".", package))
    for profile in profiles:
        if profile.incomplete_reason is not None:
            issues.add(
                RunIssue(profile.incomplete_reason, profile.config or ".", profile.package or ".")
            )
    tests, closures = _run_closures(graph, profiles, digests)
    if not set(tests) <= digests.keys() or not set(graph.available) <= digests.keys():
        issues.add(RunIssue("incomplete-snapshot", ".", package or "."))
    pin_kind = "py-pins" if request.runner == "pytest" else "ts-pins"
    pin = scope_node(pin_kind, package)
    dependencies = input_paths(graph.forward_inputs(), pin)
    locks = {path for dependency in dependencies for path in graph.lockfiles.get(dependency, ())}
    return PreparedRun(
        package=package or ".",
        config=config,
        tests=tests,
        inputs=closures,
        forbidden={test: graph.forbidden[test] for test in tests if test in graph.forbidden},
        digests=digests,
        lockfiles=frozenset(locks),
        issues=tuple(sorted(issues)),
        unanchored_sites=graph.unanchored_sites,
    )


def run_package(raw: str | None) -> str | None:
    if raw is None:
        return None
    if raw.startswith("/") or "\\" in raw or (package := local_path("", raw)) is None:
        raise MeizelError(f"{raw}: package must be a repository-relative directory")
    return "" if package == "." else package
