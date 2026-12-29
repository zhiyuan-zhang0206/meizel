"""Plan and exchange versioned, runner-bound test passes."""

from __future__ import annotations

import hashlib
import json
import re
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
    pass_key,
    pass_schema,
)
from meizel.test_graph.dependencies import DependencyReaders
from meizel.test_graph.runner_queries import (
    PreparedRun,
    RunAssessment,
    RunIssue,
    RunRequest,
    evaluate_outcomes,
    parse_reports,
)

__all__ = [
    "CacheDeps",
    "CacheExport",
    "CacheImport",
    "CachePlan",
    "CachePrune",
    "CacheRecord",
    "CacheReport",
    "CacheRepository",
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


@dataclass(frozen=True)
class CachePlan:
    runner: str
    package: str | None
    lane: str
    tests_file: str | None
    closures_file: str | None
    runner_arg: Sequence[str]
    pytest_arg: Sequence[str]
    inventory: str | None
    execution: str | None
    env: Sequence[str]
    ttl_days: int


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
    opts: CachePlan,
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


def _plan(repo: CacheRepository, deps: CacheDeps, opts: CachePlan) -> int:
    if opts.pytest_arg and opts.runner != "pytest":
        raise MeizelError("--pytest-arg requires the pytest runner")
    args = opts.runner_arg or opts.pytest_arg
    runner_args = _runner_args(opts.runner, args)
    package = deps.package_target(opts.package) if opts.package is not None else None
    extra = _environment(opts.env)
    graph = repo.prepare_test_run(
        RunRequest(opts.runner, package, runner_args.config), deps.readers
    )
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

    normalized = runner_args.normalized
    if normalized is not None and runner_args.config is not None:
        if graph.config is None:
            normalized = None
        else:
            normalized = [
                f"--config={graph.config}" if arg == "--config" else arg for arg in normalized
            ]
    if normalized is None:
        reason("unsupported-runner-args")
    execution, environment, execution_reason = _execution(repo, deps, opts, graph, extra)
    if execution_reason is not None:
        reason(execution_reason)
    inventory, inventory_reason = _inventory(
        deps, opts, graph, execution.get("profile") if execution else None
    )
    if inventory_reason is not None:
        reason(inventory_reason)

    invocation = _canonical_digest(
        {
            "runner": opts.runner,
            "package": graph.package,
            "config": graph.config,
            "args": normalized if normalized is not None else list(args),
            "execution": execution,
            "environment": {**environment, **extra},
        }
    )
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


def _outcomes(
    repo: CacheRepository, deps: CacheDeps, opts: CacheRecord | CacheReport, plan: dict[str, Any]
) -> tuple[Mapping[str, str], RunAssessment]:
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
    return parsed.outcomes, evaluate_outcomes(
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
    outcomes, assessment = _outcomes(repo, deps, opts, plan)
    durations = _read_durations(deps, opts.durations)
    skippable: list[str] = plan["skippable"]
    passed = [test for test in skippable if outcomes.get(test) == "passed"]
    print(
        json.dumps(
            {
                "diagnostics": assessment.diagnostics,
                "saved_seconds": sum((durations.get(test, 0.0) for test in passed), 0.0),
                "unbounded": dict(
                    Counter(reason.partition(":")[0] for reason in plan["unbounded"].values())
                ),
                "uncacheable": dict(
                    Counter(reason.partition(":")[0] for reason in plan["uncacheable"].values())
                ),
                "would_skip": len(skippable),
                "would_skip_failed": [test for test in skippable if outcomes.get(test) == "failed"],
                "would_skip_not_run": [
                    test for test in skippable if outcomes.get(test) not in {"passed", "failed"}
                ],
                "would_skip_passed": len(passed),
            },
            indent=2,
            sort_keys=True,
        )
    )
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
    shape: CachePlan | CacheRecord | CacheReport | CacheExport | CacheImport | CachePrune,
) -> int:
    if isinstance(shape, CachePlan) and mode == "plan":
        return _plan(repo, deps, shape)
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
