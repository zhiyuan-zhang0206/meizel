"""Plan and exchange versioned, runner-bound test passes."""

from __future__ import annotations

import hashlib
import html
import json
import math
import re
import sys
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

from meizel.graph.model import MeizelError
from meizel.source_text import is_mapping, is_object_list
from meizel.test_graph import (
    LEGACY_PASS_PREFIX,
    PASS_PREFIX,
    SCHEMA,
    CachePolicy,
    InputClosure,
    decode_pass,
    encode_pass,
    is_digest,
    is_fresh,
    parse_utc_day,
    pass_key,
    pass_schema,
)
from meizel.test_graph.dependencies import DependencyReaders
from meizel.test_graph.runner_queries import (
    ParsedReports,
    PreparedRun,
    RunAssessment,
    RunIssue,
    RunRequest,
    evaluate_outcomes,
    parse_reports,
)

__all__ = [
    "CacheAttest",
    "CacheBoundary",
    "CacheDeps",
    "CacheExecution",
    "CacheExport",
    "CacheImport",
    "CacheObserve",
    "CachePlan",
    "CachePrune",
    "CacheRecord",
    "CacheReport",
    "CacheRepository",
    "boundary",
    "run_cache_command",
]


class CacheRepository(Protocol):
    @property
    def root(self) -> Path: ...

    def load_text(self, rel: str, *, default: str | None = None) -> str: ...
    def prepare_test_run(self, request: RunRequest, readers: DependencyReaders) -> PreparedRun: ...
    def snapshot_digests(self) -> dict[str, str]: ...
    def cache_get_many(self, keys: Collection[str]) -> dict[str, str]: ...
    def cache_put_many(self, entries: Mapping[str, str]) -> None: ...
    def cache_items(self, prefix: str) -> dict[str, str]: ...
    def cache_delete_many(self, keys: Collection[str]) -> None: ...


@dataclass(frozen=True, slots=True)
class CacheDeps:
    base: Path
    read_file: Callable[[Path, str], str]
    today: str
    readers: DependencyReaders
    package_target: Callable[[str], str]
    write: Callable[[Path, str], None]
    dirty_tree: Callable[[Path], bool]
    read_binary: Callable[[Path], bytes]
    host_platform: Callable[[], tuple[str, str]]
    env_value: Callable[[str], str | None]


@dataclass(frozen=True)
class CacheBoundary:
    runner: str
    package: str | None
    config: str | None
    lane: str
    runner_arg: Sequence[str]
    execution: str | None
    env: Sequence[str]


@dataclass(frozen=True)
class CachePlan(CacheBoundary):
    tests_file: str | None
    closures_file: str | None
    pytest_arg: Sequence[str]
    inventory: str | None
    ttl_days: int
    run_files_out: str | None


@dataclass(frozen=True)
class CacheObserve(CacheBoundary):
    junit: str
    evidence_out: str
    cwd: str | None
    child: Sequence[str]


@dataclass(frozen=True)
class CacheAttest:
    plan: str
    evidence: Sequence[str]
    junit: Sequence[str]
    nonce: str
    mode: str
    out: str
    config: str | None
    runner_arg: Sequence[str]
    execution: str | None
    env: Sequence[str]


@dataclass(frozen=True)
class CacheExecution:
    runner: str
    package: str | None
    config: str | None
    profile: str
    runtime: Sequence[str]
    lockfile: Sequence[str]
    isolated: bool
    deterministic: bool
    out: str


@dataclass(frozen=True)
class CacheRecord:
    plan: str
    junit: Sequence[str]
    vitest_json: Sequence[str]
    receipt: str | None
    run: str


@dataclass(frozen=True)
class CacheReport:
    plan: str
    junit: Sequence[str]
    vitest_json: Sequence[str]
    receipt: str | None
    durations: str | None
    markdown_summary: str | None
    strict: bool


@dataclass(frozen=True)
class CacheExport:
    ttl_days: int


@dataclass(frozen=True)
class CacheImport:
    file: str
    ttl_days: int


@dataclass(frozen=True)
class CachePrune:
    ttl_days: int


_EXE_FIELDS = frozenset(
    {
        "schema",
        "runner",
        "package",
        "config",
        "profile",
        "runtime",
        "platform",
        "architecture",
        "dependency_identity",
        "lockfiles",
        "isolated",
        "deterministic",
        "environment",
    }
)
_INVENTORY_FIELDS = frozenset({"schema", "runner", "package", "config", "profile", "files"})
_PLAN_FIELDS = frozenset(
    {
        "schema",
        "runner",
        "package",
        "config",
        "lane",
        "decision",
        "affected",
        "collected",
        "keys",
        "skippable",
        "run",
        "unanchored_sites",
        "uncacheable",
        "unbounded",
        "reasons",
        "snapshot",
        "invocation",
        "plan_id",
    }
)
_PYTEST_SCHEDULE_AND_REPORT_OPTIONS = frozenset(
    {
        "--color",
        "--tb",
        "--durations",
        "--durations-min",
        "--junitxml",
        "-n",
        "--numprocesses",
        "--dist",
        "--splits",
        "--group",
        "--splitting-algorithm",
        "--junit-xml",
    }
)
_PYTEST_VERBOSITY = re.compile(r"-(?:q+|v+|r[A-Za-z]+)")
_PYTEST_PARTIAL_OPTIONS = frozenset(
    {
        "--keyword",
        "--lf",
        "--last-failed",
        "--ff",
        "--failed-first",
        "--sw",
        "--stepwise",
        "--sw-skip",
        "--stepwise-skip",
        "-x",
        "--exitfirst",
        "--maxfail",
        "--collect-only",
        "--collectonly",
        "--co",
        "--pdb",
        "--deselect",
        "--pyargs",
    }
)
_PYTEST_BEHAVIOR_VALUES = frozenset(
    {
        "-W",
        "-m",
        "-o",
        "-p",
        "-c",
        "--override-ini",
        "--rootdir",
        "--confcutdir",
        "--import-mode",
        "--ignore",
        "--ignore-glob",
    }
)
_PYTEST_INLINE_WORKERS = re.compile(r"-n(?:[0-9]+|auto|logical)")
# Vitest loads other reporter names as executable modules.
_VITEST_BUILTIN_REPORTERS = frozenset(
    {
        "agent",
        "blob",
        "default",
        "dot",
        "github-actions",
        "hanging-process",
        "json",
        "junit",
        "minimal",
        "tap",
        "tap-flat",
        "tree",
        "verbose",
    }
)
_VITEST_REPORT_OPTIONS = frozenset(
    {
        "--reporter",
        "--outputFile",
        "--outputFile.json",
        "--outputFile.junit",
    }
)
_VITEST_OPTIONS: Mapping[str, frozenset[str]] = {
    "--pool": frozenset({"forks", "threads"}),
    "--environment": frozenset({"node", "jsdom", "happy-dom"}),
    "--isolate": frozenset({"true"}),
}


def _canonical_digest(value: object) -> str:
    canonical = json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _digest_files(paths: Iterable[str], digests: Mapping[str, str]) -> str:
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.encode())
        digest.update(b"\0")
        digest.update(digests.get(path, "absent").encode())
        digest.update(b"\0")
    return digest.hexdigest()


def _snapshot(repo: CacheRepository) -> str | None:
    try:
        digests = repo.snapshot_digests()
    except (MeizelError, OSError, UnicodeError):
        return None
    return _digest_files(digests, digests)


def _lines(deps: CacheDeps, path: str) -> list[str]:
    try:
        text = deps.read_file(deps.base, path)
    except (OSError, UnicodeError) as error:
        raise MeizelError(f"{path}: cannot read: {error}") from error
    return [line.strip() for line in text.split("\n") if line.strip()]


def _json(deps: CacheDeps, path: str) -> object:
    try:
        return json.loads(deps.read_file(deps.base, path))
    except (OSError, ValueError, RecursionError) as error:
        raise MeizelError(f"{path}: cannot read as JSON: {error}") from error


def _evidence(deps: CacheDeps, path: str) -> Mapping[str, object]:
    try:
        document = _json(deps, path)
    except MeizelError:
        return {}
    return document if is_mapping(document) else {}


def _is_path(path: object) -> bool:
    return (
        isinstance(path, str)
        and "\\" not in path
        and "\0" not in path
        and all(part not in {"", ".", ".."} for part in path.split("/"))
        and not any("\ud800" <= char <= "\udfff" for char in path)
    )


def _string_list(value: object) -> list[str] | None:
    if not is_object_list(value) or any(not isinstance(item, str) for item in value):
        return None
    return [item for item in value if isinstance(item, str)]


def _ordered_paths(paths: list[str]) -> bool:
    return all(_is_path(path) for path in paths) and paths == sorted(set(paths))


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


@dataclass(frozen=True)
class _RunnerArgs:
    config: str | None
    normalized: list[str] | None


def _pytest_args(args: Sequence[str]) -> _RunnerArgs:
    kept: list[str] = []
    index = 0
    positional = False
    while index < len(args):
        arg = args[index]
        index += 1
        flag, sep, inline = arg.partition("=")
        if positional:
            if "::" in arg:
                return _RunnerArgs(None, None)
        elif arg == "--":
            positional = True
        elif flag in _PYTEST_PARTIAL_OPTIONS or (
            flag.startswith("-") and flag[1:].lstrip("qv").startswith(("k", "x"))
        ):
            return _RunnerArgs(None, None)
        elif flag in _PYTEST_SCHEDULE_AND_REPORT_OPTIONS:
            value = inline if sep else args[index] if index < len(args) else ""
            if not value or (not sep and value.startswith("-")):
                return _RunnerArgs(None, None)
            index += not sep
            continue
        elif (
            arg in {"--quiet", "--verbose", "--no-header"}
            or _PYTEST_VERBOSITY.fullmatch(arg)
            or _PYTEST_INLINE_WORKERS.fullmatch(arg)
        ):
            continue
        elif flag in _PYTEST_BEHAVIOR_VALUES:
            kept.append(arg)
            if not sep:
                if index == len(args) or args[index].startswith("-"):
                    return _RunnerArgs(None, None)
                kept.append(args[index])
                index += 1
            continue
        elif not arg.startswith("-") and "::" in arg:
            return _RunnerArgs(None, None)
        kept.append(arg)
    return _RunnerArgs(None, kept)


def _runner_args(runner: str, args: Sequence[str]) -> _RunnerArgs:
    if runner == "pytest":
        return _pytest_args(args)
    config = None
    normalized: list[str] = []
    seen: set[str] = set()
    supported = True
    runs = 0
    value_options = {"--config", *_VITEST_OPTIONS, *_VITEST_REPORT_OPTIONS}
    index = 0
    while index < len(args):
        flag, separator, inline = args[index].partition("=")
        index += 1
        value = inline if separator else None
        if (
            value is None
            and flag in value_options
            and index < len(args)
            and not args[index].startswith("-")
        ):
            value = args[index]
            index += 1
        if flag == "--reporter":
            allowed = value in _VITEST_BUILTIN_REPORTERS
        elif flag in _VITEST_REPORT_OPTIONS:
            allowed = bool(value)
        elif flag in {"run", "--run"} and value is None:
            runs += 1
            allowed = True
        elif flag == "--config" and value and config is None:
            config = value
            normalized.append(flag)
            allowed = True
        elif flag not in seen and flag in _VITEST_OPTIONS and value in _VITEST_OPTIONS[flag]:
            seen.add(flag)
            normalized.append(f"{flag}={value}")
            allowed = True
        else:
            allowed = False
        supported &= allowed
    supported &= runs == 1
    normalized.insert(0, "run")
    return _RunnerArgs(config, normalized if supported else None)


def _execution(
    repo: CacheRepository,
    deps: CacheDeps,
    opts: CacheBoundary,
    graph: PreparedRun,
    extra: Mapping[str, str],
) -> tuple[Mapping[str, object] | None, Mapping[str, object], str | None]:
    if opts.execution is None:
        return None, {}, "missing-execution"
    value = _evidence(deps, opts.execution)
    environment, runtime = value.get("environment"), value.get("runtime")
    lockfiles = _string_list(value.get("lockfiles"))
    names = ("node", "vite", "vitest") if opts.runner == "vitest" else ("python", "pytest")
    if (
        value.keys() != _EXE_FIELDS
        or value["schema"] != SCHEMA
        or value["runner"] != opts.runner
        or value["package"] != graph.package
        or value["config"] != graph.config
        or any(
            not _nonempty(value[field])
            for field in ("profile", "platform", "architecture", "dependency_identity")
        )
        or value["isolated"] is not True
        or value["deterministic"] is not True
        or lockfiles is None
        or not _ordered_paths(lockfiles)
        or lockfiles != sorted(graph.lockfiles)
        or not is_mapping(runtime)
        or any(not _nonempty(runtime.get(name)) for name in names)
        or any(not _nonempty(version) for version in runtime.values())
        or (opts.runner == "vitest" and str(runtime["vitest"]).split(".")[0] not in {"4", "5"})
        or not is_mapping(environment)
        or any(
            not name or "=" in name or "\0" in name or not (item is None or isinstance(item, str))
            for name, item in environment.items()
        )
        or any(name in environment and environment[name] != item for name, item in extra.items())
        or not set(
            CachePolicy.from_policy_text(repo.load_text("meizel.policy.toml", default="")).env
        )
        <= environment.keys()
    ):
        return None, {}, "invalid-execution"
    return value, environment, None


def _inventory(
    deps: CacheDeps, opts: CachePlan, graph: PreparedRun, profile: object
) -> tuple[list[str] | None, str | None]:
    if opts.inventory is None:
        return None, "missing-inventory"
    value = _evidence(deps, opts.inventory)
    paths = _string_list(value.get("files"))
    files = sorted(paths) if paths is not None else None
    package, config = value.get("package"), value.get("config")
    if (
        value.keys() != _INVENTORY_FIELDS
        or value["schema"] != SCHEMA
        or not isinstance(value["runner"], str)
        or (package != "." and not _is_path(package))
        or (config is not None and not _is_path(config))
        or not _nonempty(value["profile"])
        or files is None
        or not _ordered_paths(files)
    ):
        return None, "invalid-inventory"
    if (
        value["runner"] != opts.runner
        or package != graph.package
        or config != graph.config
        or (profile is not None and value["profile"] != profile)
        or files
        not in (
            sorted(graph.tests),
            sorted(test for test in graph.tests if _selected(graph, opts.lane, test)),
        )
    ):
        return None, "inventory-mismatch"
    return files, None


def _in_lane(lane: str, *, native: bool) -> bool:
    return lane == "all" or (lane == "native") == native


def _selected(graph: PreparedRun, lane: str, test: str) -> bool:
    return test in graph.tests and _in_lane(lane, native=graph.tests[test] is not None)


def _host_closures(
    deps: CacheDeps, path: str | None, graph: PreparedRun, lane: str
) -> dict[str, InputClosure]:
    if path is None:
        return {}
    document = _json(deps, path)
    invalid = f"{path}: expected closures by test with files or an unbounded reason"
    if not is_mapping(document):
        raise MeizelError(invalid)
    closures: dict[str, InputClosure] = {}
    for test, entry in document.items():
        if not is_mapping(entry) or not entry.keys() <= {"files", "unbounded"}:
            raise MeizelError(invalid)
        reason = entry.get("unbounded")
        if reason is not None and not isinstance(reason, str):
            raise MeizelError(invalid)
        files = _string_list(entry.get("files", []))
        if files is None:
            raise MeizelError(invalid)
        if not _selected(graph, lane, test):
            raise MeizelError(f"{path}: {test}: test is outside the requested runner and lane")
        if (
            (reason is not None and not reason.strip())
            or ("files" not in entry and reason is None)
            or any(not _is_path(file) or file not in graph.digests for file in files)
        ):
            raise MeizelError(f"{path}: {test}: invalid test input closure")
        closures[test] = InputClosure(frozenset(files), reason)
    return closures


def _environment(items: Sequence[str]) -> dict[str, str]:
    extra: dict[str, str] = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not name or not sep:
            raise MeizelError("--env requires NAME=VALUE")
        extra[name] = value
    return extra


def _result_key(invocation: str, test: str, files: str) -> str:
    return _canonical_digest(
        {
            "schema": SCHEMA,
            "tool": "test-graph-v2",
            "invocation": invocation,
            "test": test,
            "lane": "static",
            "files": files,
        }
    )


def _classify_tests(
    graph: PreparedRun,
    affected: Sequence[str],
    host_closures: Mapping[str, InputClosure],
    invocation: str,
    reasons: set[RunIssue],
    *,
    cacheable: bool,
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    keys: dict[str, str] = {}
    uncacheable: dict[str, str] = {}
    unbounded: dict[str, str] = {}
    for test in affected:
        native = graph.tests[test]
        closure, extra_inputs = graph.inputs.get(test), host_closures.get(test)
        unresolved = closure.unbounded if closure is not None else None
        if unresolved is None and extra_inputs is not None:
            unresolved = extra_inputs.unbounded
        if unresolved is not None:
            unbounded[test] = unresolved
            reasons.add(RunIssue(unresolved.partition(":")[0], test, graph.package))
        if native is not None:
            uncacheable[test] = f"native-lane:{native}"
        elif test in graph.forbidden:
            uncacheable[test] = graph.forbidden[test]
        elif unresolved is not None:
            uncacheable[test] = unresolved
        elif closure is None:
            uncacheable[test] = "no-closure"
        elif cacheable:
            files = closure.files | extra_inputs.files if extra_inputs else closure.files
            keys[test] = _result_key(invocation, test, _digest_files(files, graph.digests))
        if test in uncacheable:
            reasons.add(RunIssue(uncacheable[test].partition(":")[0], test, graph.package))
    return keys, uncacheable, unbounded


@dataclass(frozen=True)
class _Invocation:
    graph: PreparedRun
    execution: Mapping[str, object] | None
    digest: str
    issues: tuple[str, ...]


def _prepare_invocation(
    repo: CacheRepository, deps: CacheDeps, opts: CacheBoundary, args: Sequence[str]
) -> _Invocation:
    runner_args = _runner_args(opts.runner, args)
    if opts.config is not None and runner_args.config is not None:
        raise MeizelError("specify runner config only once")
    if opts.config is not None and opts.runner == "vitest":
        args = [*args, f"--config={opts.config}"]
        runner_args = _runner_args(opts.runner, args)
    package = deps.package_target(opts.package) if opts.package is not None else None
    extra = _environment(opts.env)
    graph = repo.prepare_test_run(
        RunRequest(opts.runner, package, runner_args.config or opts.config), deps.readers
    )
    normalized = runner_args.normalized
    if normalized is not None and runner_args.config is not None:
        normalized = (
            None
            if graph.config is None
            else [f"--config={graph.config}" if arg == "--config" else arg for arg in normalized]
        )
    execution, environment, error = _execution(repo, deps, opts, graph, extra)
    issues = tuple(
        code for code in ("unsupported-runner-args" if normalized is None else None, error) if code
    )
    digest = _canonical_digest(
        {
            "runner": opts.runner,
            "package": graph.package,
            "config": graph.config,
            "args": normalized if normalized is not None else list(args),
            "execution": execution,
            "environment": {**environment, **extra},
        }
    )
    return _Invocation(graph, execution, digest, issues)


def boundary(repo: CacheRepository, deps: CacheDeps, opts: CacheBoundary) -> dict[str, object]:
    dirty_before = deps.dirty_tree(repo.root)
    invocation = _prepare_invocation(repo, deps, opts, opts.runner_arg)
    if opts.execution is not None and invocation.execution is None:
        raise MeizelError("invalid-execution")
    snapshot = _digest_files(invocation.graph.digests, invocation.graph.digests)
    dirty_after = deps.dirty_tree(repo.root)
    return {
        "schema": SCHEMA,
        "snapshot": snapshot,
        "invocation": invocation.digest,
        "dirty": dirty_before or dirty_after,
    }


def _plan(repo: CacheRepository, deps: CacheDeps, opts: CachePlan) -> int:
    if opts.pytest_arg and opts.runner != "pytest":
        raise MeizelError("--pytest-arg requires the pytest runner")
    prepared = _prepare_invocation(repo, deps, opts, opts.runner_arg or opts.pytest_arg)
    graph, execution, invocation = prepared.graph, prepared.execution, prepared.digest
    affected = (
        sorted(set(_lines(deps, opts.tests_file)))
        if opts.tests_file is not None
        else sorted(test for test in graph.tests if _selected(graph, opts.lane, test))
    )
    for test in affected:
        if not _selected(graph, opts.lane, test):
            raise MeizelError(
                f"{opts.tests_file}: {test}: test is outside the requested runner and lane"
            )
    host_closures = _host_closures(deps, opts.closures_file, graph, opts.lane)
    snapshot = _digest_files(graph.digests, graph.digests)
    reasons = set(graph.issues)

    def reason(code: str, path: str = ".") -> None:
        reasons.add(RunIssue(code.partition(":")[0], path, graph.package))

    for issue in prepared.issues:
        reason(issue)
    inventory, inventory_reason = _inventory(
        deps, opts, graph, execution.get("profile") if execution else None
    )
    if inventory_reason is not None:
        reason(inventory_reason)

    decision = "FULL" if reasons else "SELECTED" if affected else "SKIP"
    keys, uncacheable, unbounded = _classify_tests(
        graph, affected, host_closures, invocation, reasons, cacheable=decision != "FULL"
    )
    unanchored_sites = {
        path: sites
        for warning in unbounded.values()
        if warning.startswith("unanchored-read:")
        and (path := warning.removeprefix("unanchored-read:"))
        and (sites := graph.unanchored_sites.get(path))
    }
    if decision != "FULL" and _snapshot(repo) != snapshot:
        reason("snapshot-mismatch")
        decision = "FULL"
        keys.clear()
    passes = repo.cache_get_many([pass_key(key) for key in keys.values()])
    skippable = sorted(
        test
        for test, key in keys.items()
        if (value := passes.get(pass_key(key))) is not None
        and is_fresh(value, deps.today, opts.ttl_days)
    )
    plan = {
        "schema": SCHEMA,
        "runner": opts.runner,
        "package": graph.package,
        "config": graph.config,
        "lane": opts.lane,
        "decision": decision,
        "affected": affected,
        "collected": sorted(graph.tests),
        "keys": keys,
        "skippable": skippable,
        "run": sorted(set(affected) - set(skippable)),
        "uncacheable": uncacheable,
        "unanchored_sites": unanchored_sites,
        "unbounded": unbounded,
        "reasons": [asdict(item) for item in sorted(reasons)],
        "snapshot": snapshot,
        "invocation": invocation,
    }
    if inventory is not None and inventory != plan["collected"]:
        plan["inventory"] = inventory
    if opts.run_files_out is not None:
        deps.write(deps.base / opts.run_files_out, "".join(f"{test}\n" for test in plan["run"]))
    plan_id = _canonical_digest(plan)
    print(json.dumps({**plan, "plan_id": plan_id}, indent=2, sort_keys=True))
    return 0


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and is_digest(value)


def _read_plan(deps: CacheDeps, path: str) -> dict[str, Any]:
    document = _json(deps, path)
    invalid = MeizelError(f"{path}: invalid v2 test-cache plan")
    if not is_mapping(document) or document.keys() - {"inventory"} != _PLAN_FIELDS:
        raise invalid
    for name in ("keys", "unbounded", "uncacheable"):
        mapping = document[name]
        if not is_mapping(mapping) or not all(isinstance(value, str) for value in mapping.values()):
            raise invalid
    unanchored_sites = document["unanchored_sites"]
    if not is_mapping(unanchored_sites) or not all(
        is_object_list(sites)
        and all(
            is_object_list(site)
            and len(site) == 2
            and type(site[0]) is int
            and 0 <= site[0] < 2**64
            and isinstance(site[1], str)
            for site in sites
        )
        for sites in unanchored_sites.values()
    ):
        raise invalid
    reasons = document["reasons"]
    if not is_object_list(reasons) or not all(
        is_mapping(entry)
        and entry.keys() == {"code", "path", "scope"}
        and all(isinstance(value, str) for value in entry.values())
        for entry in reasons
    ):
        raise invalid
    path_sets: dict[str, set[str]] = {}
    for name in ("affected", "collected", "run", "skippable"):
        paths = _string_list(document[name])
        if paths is None or not _ordered_paths(paths):
            raise invalid
        path_sets[name] = set(paths)
    if "inventory" in document:
        inventory = _string_list(document["inventory"])
        if (
            inventory is None
            or not _ordered_paths(inventory)
            or not path_sets["affected"] <= set(inventory) <= path_sets["collected"]
        ):
            raise invalid
    affected, run, skipped = (path_sets[field] for field in ("affected", "run", "skippable"))
    keys, uncacheable, unbounded = document["keys"], document["uncacheable"], document["unbounded"]
    if not (is_mapping(keys) and is_mapping(uncacheable) and is_mapping(unbounded)):
        raise invalid
    if (
        document["schema"] != SCHEMA
        or document["runner"] not in ("pytest", "vitest")
        or document["lane"] not in ("static", "native", "all")
        or (document["package"] != "." and not _is_path(document["package"]))
        or (document["config"] is not None and not _is_path(document["config"]))
        or not _is_digest(document["snapshot"])
        or not _is_digest(document["invocation"])
        or not affected <= path_sets["collected"]
        or run & skipped
        or run | skipped != affected
        or not skipped <= keys.keys() <= affected
        or not uncacheable.keys() <= run
        or not unbounded.keys() <= run
        or keys.keys() & (uncacheable.keys() | unbounded.keys())
        or not all(_is_digest(digest) for digest in keys.values())
    ):
        raise invalid
    decision = document["decision"]
    if (
        decision not in ("FULL", "SKIP", "SELECTED")
        or (decision == "FULL" and keys)
        or (decision == "SKIP" and affected)
        or (decision == "SELECTED" and not affected)
    ):
        raise invalid
    payload = dict(document)
    actual_id = payload.pop("plan_id")
    if not isinstance(actual_id, str):
        raise invalid
    if _canonical_digest(payload) != actual_id:
        raise MeizelError(f"{path}: v2 plan_id does not match the plan")
    return dict(document)


def _write_document(deps: CacheDeps, path: str, document: Mapping[str, object]) -> None:
    deps.write(deps.base / path, json.dumps(document, sort_keys=True) + "\n")


def _boundary_mismatch(value: object, plan: Mapping[str, object]) -> str | None:
    if not is_mapping(value) or type(value.get("dirty")) is not bool:
        return "invalid-evidence"
    if value.get("dirty") is True:
        return "dirty-worktree"
    for field in ("snapshot", "invocation"):
        if value.get(field) != plan[field]:
            return f"{field}-mismatch"
    return None


def _verify_empty_run(
    repo: CacheRepository, deps: CacheDeps, opts: CacheAttest, plan: dict[str, Any]
) -> str | None:
    if opts.mode != "active" or plan["decision"] != "SELECTED" or plan["run"]:
        return "unpaired-evidence"
    if opts.execution is None:
        return "missing-execution"
    try:
        current = boundary(
            repo,
            deps,
            CacheBoundary(
                plan["runner"],
                plan["package"],
                opts.config,
                plan["lane"],
                opts.runner_arg,
                opts.execution,
                opts.env,
            ),
        )
    except (MeizelError, OSError):
        return "invalid-current-boundary"
    return _boundary_mismatch(current, plan)


def _attest(repo: CacheRepository, deps: CacheDeps, opts: CacheAttest) -> int:
    def reject(code: str, path: str) -> int:
        print(json.dumps({"diagnostic": code, "path": path}, sort_keys=True), file=sys.stderr)
        return 1

    try:
        plan = _read_plan(deps, opts.plan)
    except MeizelError:
        return reject("invalid-plan", opts.plan)
    if len(opts.evidence) != len(opts.junit):
        return reject("unpaired-evidence", opts.plan)
    if not opts.nonce.strip():
        return reject("invalid-nonce", opts.plan)
    if not opts.evidence and (error := _verify_empty_run(repo, deps, opts, plan)):
        return reject(error, opts.plan)
    texts: list[str] = []
    digests: list[str] = []
    days: list[str] = []
    exit_code = 0
    for evidence, junit in zip(opts.evidence, opts.junit, strict=True):
        observed = _evidence(deps, evidence)
        day = observed.get("completed_day")
        status = observed.get("exit_code")
        if (
            observed.get("schema") != SCHEMA
            or not isinstance(day, str)
            or parse_utc_day(day) is None
            or day > deps.today
            or type(status) is not int
            or not -(2**63) <= status < 2**63
            or not _nonempty(observed.get("junit"))
        ):
            return reject("invalid-evidence", evidence)
        for edge in ("before", "after"):
            if error := _boundary_mismatch(observed.get(edge), plan):
                return reject(error, evidence)
        try:
            text = deps.read_file(deps.base, junit)
        except (OSError, UnicodeError):
            return reject("invalid-report", junit)
        digest = hashlib.sha256(text.encode()).hexdigest()
        if digest != observed.get("report_digest"):
            return reject("report-digest-mismatch", junit)
        if digest in digests:
            return reject("duplicate-report", junit)
        texts.append(text)
        digests.append(digest)
        days.append(day)
        exit_code = exit_code or status
    parsed = parse_reports(repo.root, plan, "junit", texts)
    if errors := sorted(set(parsed.diagnostics) - {"runner-global-error"}):
        return reject(errors[0], opts.plan)
    expected = (
        plan.get("inventory", plan["collected"])
        if opts.mode == "shadow" or plan["decision"] != "SELECTED"
        else plan["run"]
    )
    if set(expected) - parsed.outcomes.keys():
        return reject("reported-missing-files", opts.plan)
    if parsed.outcomes.keys() - set(expected):
        return reject("reported-unexpected-files", opts.plan)
    snapshot = plan["snapshot"]
    try:
        _write_document(
            deps,
            opts.out,
            {
                "schema": SCHEMA,
                "plan_id": plan["plan_id"],
                "snapshot": snapshot,
                "invocation": plan["invocation"],
                "nonce": opts.nonce,
                "mode": opts.mode,
                "attempted": sorted(parsed.outcomes),
                "exit_code": exit_code,
                "reports": digests,
                "completed_day": max(days, default=deps.today),
                "read_only": False,
                "snapshot_before": snapshot,
                "snapshot_after": snapshot,
                "dirty_before": False,
                "dirty_after": False,
            },
        )
    except MeizelError:
        return reject("cannot-write-receipt", opts.out)
    return 0


def _generate_execution(repo: CacheRepository, deps: CacheDeps, opts: CacheExecution) -> int:
    runtime = _environment(opts.runtime)
    names = ("node", "vite", "vitest") if opts.runner == "vitest" else ("python", "pytest")
    if (
        not opts.isolated
        or not opts.deterministic
        or not opts.profile.strip()
        or any(not _nonempty(runtime.get(name)) for name in names)
        or any(not _nonempty(value) for value in runtime.values())
        or (opts.runner == "vitest" and runtime["vitest"].split(".")[0] not in {"4", "5"})
    ):
        raise MeizelError("invalid-execution")
    locks: dict[str, str] = {}
    for item in opts.lockfile:
        path = deps.package_target(item)
        if not _is_path(path) or path in locks:
            raise MeizelError("invalid lockfile path")
        try:
            locks[path] = hashlib.sha256(deps.read_binary(repo.root / path)).hexdigest()
        except OSError as error:
            raise MeizelError(f"{item}: cannot read lockfile") from error
    names = CachePolicy.from_policy_text(repo.load_text("meizel.policy.toml", default="")).env
    package = deps.package_target(opts.package or ".")
    config = (
        deps.package_target((Path(package) / opts.config).as_posix())
        if opts.config is not None
        else None
    )
    if config is not None and not _is_path(config):
        raise MeizelError("invalid config path")
    host_platform, architecture = deps.host_platform()
    _write_document(
        deps,
        opts.out,
        {
            "schema": SCHEMA,
            "runner": opts.runner,
            "package": package or ".",
            "config": config,
            "profile": opts.profile,
            "runtime": runtime,
            "platform": host_platform,
            "architecture": architecture,
            "dependency_identity": _canonical_digest(locks),
            "lockfiles": sorted(locks),
            "isolated": True,
            "deterministic": True,
            "environment": {name: deps.env_value(name) for name in names},
        },
    )
    return 0


def _outcomes(
    repo: CacheRepository, deps: CacheDeps, opts: CacheRecord | CacheReport, plan: dict[str, Any]
) -> tuple[ParsedReports, RunAssessment]:
    paths = opts.vitest_json or opts.junit
    report_format = "vitest-json" if opts.vitest_json else "junit"
    texts: list[str] = []
    for path in paths:
        try:
            texts.append(deps.read_file(deps.base, path))
        except (OSError, UnicodeError) as error:
            raise MeizelError(f"{path}: cannot read: {error}") from error
    report_digests = [hashlib.sha256(text.encode()).hexdigest() for text in texts]
    receipt = _evidence(deps, opts.receipt) if opts.receipt is not None else None
    parsed = parse_reports(repo.root, plan, report_format, texts, receipt)
    return parsed, evaluate_outcomes(
        plan, parsed, receipt, _snapshot(repo), report_digests, deps.today
    )


def _record(repo: CacheRepository, deps: CacheDeps, opts: CacheRecord) -> int:
    plan = _read_plan(deps, opts.plan)
    _, assessment = _outcomes(repo, deps, opts, plan)
    if assessment.completed_day is not None:
        value = encode_pass(assessment.completed_day, opts.run)
        repo.cache_put_many({pass_key(plan["keys"][test]): value for test in assessment.recordable})
    print(
        json.dumps(
            {
                "diagnostics": assessment.diagnostics,
                "recorded": len(assessment.recordable),
                "tests": assessment.recordable,
            },
            sort_keys=True,
        )
    )
    return 0


def _read_durations(deps: CacheDeps, path: str | None) -> dict[str, float]:
    if path is None:
        return {}
    document = _json(deps, path)
    if not is_mapping(document):
        raise MeizelError(f"{path}: durations are a JSON object of seconds by test file")
    return {
        key: float(value)
        for key, value in document.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }


def _report(repo: CacheRepository, deps: CacheDeps, opts: CacheReport) -> int:
    plan = _read_plan(deps, opts.plan)
    reports, assessment = _outcomes(repo, deps, opts, plan)
    durations = (
        reports.durations if opts.durations is None else _read_durations(deps, opts.durations)
    )
    skippable: list[str] = plan["skippable"]
    passed = [test for test in skippable if reports.outcomes.get(test) == "passed"]
    failed = [test for test in skippable if reports.outcomes.get(test) == "failed"]
    not_run = [test for test in skippable if reports.outcomes.get(test) not in {"passed", "failed"}]
    saved = 0.0
    for test in passed:
        seconds = durations.get(test, 0.0)
        if math.isfinite(saved + seconds) and seconds >= 0:
            saved += seconds
    summary = {
        "diagnostics": assessment.diagnostics,
        "saved_seconds": saved,
        "unbounded": dict(
            Counter(reason.partition(":")[0] for reason in plan["unbounded"].values())
        ),
        "uncacheable": dict(
            Counter(reason.partition(":")[0] for reason in plan["uncacheable"].values())
        ),
        "would_skip": len(skippable),
        "would_skip_failed": failed,
        "would_skip_not_run": not_run,
        "would_skip_passed": len(passed),
    }
    if opts.markdown_summary is not None:
        affected = len(plan["affected"])
        skips = (
            sum(path not in reports.outcomes for path in skippable)
            if assessment.active
            else len(skippable)
        )
        hit_rate = 100.0 * skips / affected if affected else 0.0
        lines = [
            f"### {plan['runner']} test cache",
            "",
            f"Mode: {'active' if assessment.active else 'shadow'}",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| Planned files | {affected} |",
            f"| Eligible keys | {len(plan['keys'])} |",
            f"| {'Skipped by cache' if assessment.active else 'Would skip'} | {skips} ({hit_rate:.1f}%) |",
            f"| False positives | {len(failed)} |",
        ]
        if assessment.active:
            required = (
                plan["run"]
                if plan["decision"] == "SELECTED"
                else plan.get("inventory", plan["collected"])
            )
            missing = sum(path not in reports.outcomes for path in required)
            lines.append(f"| Required files missing from reports | {missing} |")
        else:
            lines.append(f"| Skippable files without a verdict | {len(not_run)} |")
        lines.extend(
            [
                f"| Unbounded | {len(plan['unbounded'])} |",
                f"| Uncacheable | {len(plan['uncacheable'])} |",
                f"| Estimated testcase seconds saved | {saved:.2f} |",
            ]
        )
        if failed:
            lines.extend(["", "**Warning: skippable files failed.**", ""])
            lines.extend(f"- <code>{html.escape(test, quote=False)}</code>" for test in failed)
        if assessment.diagnostics:
            lines.extend(["", "Diagnostics: " + ", ".join(assessment.diagnostics)])
        deps.write(deps.base / opts.markdown_summary, "\n".join(lines) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return int(opts.strict and not assessment.strict_ok)


def _export(repo: CacheRepository, deps: CacheDeps, opts: CacheExport) -> int:
    for prefixed_key, value in sorted(repo.cache_items(PASS_PREFIX).items()):
        key = prefixed_key.removeprefix(PASS_PREFIX)
        if is_digest(key) and is_fresh(value, deps.today, opts.ttl_days):
            print(json.dumps({"k": key, "v": value}, sort_keys=True))
    return 0


def _import(repo: CacheRepository, deps: CacheDeps, opts: CacheImport) -> int:
    entries: dict[str, str] = {}
    for line in _lines(deps, opts.file):
        item = decode_pass(line)
        if item is None:
            continue
        key, value = item.get("k"), item.get("v")
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        record = decode_pass(value)
        schema = pass_schema(record) if record is not None else None
        if schema == SCHEMA and is_digest(key) and is_fresh(value, deps.today, opts.ttl_days):
            entries[pass_key(key)] = value
        elif schema == "v1" and is_fresh(value, deps.today, opts.ttl_days, schema="v1"):
            entries[f"{LEGACY_PASS_PREFIX}{key}"] = value
    repo.cache_put_many(entries)
    print(json.dumps({"imported": len(entries)}, sort_keys=True))
    return 0


def _prune(repo: CacheRepository, deps: CacheDeps, opts: CachePrune) -> int:
    stale = [
        key
        for prefix, schema in ((PASS_PREFIX, SCHEMA), (LEGACY_PASS_PREFIX, "v1"))
        for key, value in repo.cache_items(prefix).items()
        if not is_fresh(value, deps.today, opts.ttl_days, schema=schema)
    ]
    repo.cache_delete_many(stale)
    print(json.dumps({"pruned": len(stale)}, sort_keys=True))
    return 0


def run_cache_command(
    repo: CacheRepository,
    deps: CacheDeps,
    mode: str,
    shape: CacheBoundary
    | CacheAttest
    | CacheExecution
    | CacheRecord
    | CacheReport
    | CacheExport
    | CacheImport
    | CachePrune,
) -> int:
    if isinstance(shape, CachePlan) and mode == "plan":
        return _plan(repo, deps, shape)
    if isinstance(shape, CacheBoundary) and mode == "snapshot":
        print(json.dumps(boundary(repo, deps, shape), sort_keys=True))
        return 0
    if isinstance(shape, CacheAttest) and mode == "attest":
        return _attest(repo, deps, shape)
    if isinstance(shape, CacheExecution) and mode == "execution":
        return _generate_execution(repo, deps, shape)
    if isinstance(shape, CacheRecord) and mode == "record":
        return _record(repo, deps, shape)
    if isinstance(shape, CacheReport) and mode == "report":
        return _report(repo, deps, shape)
    if isinstance(shape, CacheExport) and mode == "export":
        return _export(repo, deps, shape)
    if isinstance(shape, CacheImport) and mode == "import":
        return _import(repo, deps, shape)
    if isinstance(shape, CachePrune) and mode == "prune":
        return _prune(repo, deps, shape)
    raise MeizelError(f"test-cache {mode}: unknown mode")
