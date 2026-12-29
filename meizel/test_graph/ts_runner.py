"""Discover runner collection profiles from tracked paths and AST facts."""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass

from meizel.graph.model import MeizelError
from meizel.graph.universe import Universe, parent_of
from meizel.source_text import is_mapping, is_object_list, object_of
from meizel.test_graph.ts_runner_model import (
    RunnerProfile,
    TypeScriptDependencies,
    TypeScriptTestCatalog,
)

# Vitest 5 and Playwright share the same default test filename families. The scanner's source
# extension set is narrower; an inventory containing one of the other suffixes needs native discovery.
_DEFAULT_TEST = re.compile(r"(?:.*/)?[^/]*\.(?:test|spec)\.[cm]?[jt]sx?")
_VITEST_EXCLUDES = ("**/node_modules/**", "**/.git/**")
_CONFIG_EXTENSIONS = (".ts", ".mts", ".cts", ".js", ".mjs", ".cjs")
_SOURCE_EXTENSIONS = (*_CONFIG_EXTENSIONS, ".tsx", ".jsx")
_DEPENDENCY_TABLES = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
_VITEST_ROOT_KEYS = frozenset({"test", "root", "resolve", "envDir", "mode", "plugins"})
_VITEST_TEST_KEYS = frozenset(
    {
        "name",
        "dir",
        "include",
        "exclude",
        "setupFiles",
        "globalSetup",
        "environment",
        "globals",
        "env",
        "testTimeout",
        "hookTimeout",
        "reporters",
        "outputFile",
        "pool",
        "fileParallelism",
        "isolate",
        "maxWorkers",
        "minWorkers",
        "passWithNoTests",
        "retry",
        "browser",
        "dangerouslyIgnoreUnhandledErrors",
        "snapshotEnvironment",
        "snapshotSerializers",
    }
)
_PLAYWRIGHT_KEYS = frozenset(
    {
        "testDir",
        "testMatch",
        "testIgnore",
        "globalSetup",
        "globalTeardown",
        "timeout",
        "use",
        "reporter",
        "outputDir",
        "fullyParallel",
        "workers",
        "forbidOnly",
        "retries",
    }
)
_SAFE_ENVIRONMENTS = ("node", "jsdom", "happy-dom", "edge-runtime")
_SAFE_REPORTERS = ("default", "verbose", "dot", "json", "junit", "tap", "tap-flat", "basic", "blob")


@dataclass(frozen=True, slots=True)
class _RunnerConfig:
    directory: str
    include: tuple[re.Pattern[str], ...] | None
    exclude: tuple[re.Pattern[str], ...]
    inputs: tuple[str, ...]
    native_reasons: tuple[str, ...]
    aliases: Mapping[str, str | None]


def _relative_to(path: str, directory: str) -> str | None:
    if not directory:
        return path
    prefix = directory + "/"
    return path[len(prefix) :] if path.startswith(prefix) else None


def _owner(path: str, roots: Collection[str]) -> str:
    return max(
        (root for root in roots if _relative_to(path, root) is not None),
        default="",
        key=len,
    )


def _join(directory: str, path: str) -> str:
    if not path or path.startswith("/") or any(char in path for char in ("\\", ":", "\0")):
        raise ValueError("invalid-runner-path")
    result = posixpath.normpath(posixpath.join(directory, path))
    if result == ".." or result.startswith("../"):
        raise ValueError("invalid-runner-path")
    return "" if result == "." else result


def _table(value: object) -> Mapping[str, object]:
    if not is_mapping(value):
        raise ValueError("unsupported-runner-config")
    return value


def _path(value: object, base: str, config_dir: str) -> str:
    if isinstance(value, str):
        return _join(base, value)
    anchored = _table(value).get("$configPath")
    if not isinstance(anchored, str):
        raise TypeError("unsupported-runner-config")
    return _join(config_dir, anchored)


def _list(value: object, *, scalar: bool = False) -> list[object]:
    if is_object_list(value):
        return value
    if scalar and (isinstance(value, str) or (is_mapping(value) and "$configPath" in value)):
        return [value]
    raise ValueError("unsupported-runner-config")


def _glob(pattern: str) -> tuple[re.Pattern[str], ...]:
    normalized = pattern.removeprefix("./")
    if (
        not normalized
        or any(char in normalized for char in "\\:[]()!+@\0")
        or any(
            part in {"", ".", ".."} or ("**" in part and part != "**")
            for part in normalized.split("/")
        )
    ):
        raise ValueError("unsupported-runner-glob")
    paths = [""]
    for token in re.split(r"(\{[^{}]+\})", normalized):
        if token.startswith("{") and token.endswith("}"):
            choices = token[1:-1].split(",")
            if len(choices) < 2 or any(not re.fullmatch(r"[\w.-]+", x, re.ASCII) for x in choices):
                raise ValueError("unsupported-runner-glob")
            if len(paths) * len(choices) > 64:
                raise ValueError("unsupported-runner-glob")
            paths = [path + choice for path in paths for choice in choices]
        else:
            if "{" in token or "}" in token:
                raise ValueError("unsupported-runner-glob")
            paths = [path + token for path in paths]
    return tuple(
        re.compile(
            re.escape(path)
            .replace(r"\*\*/", "(?:.*/)?")
            .replace(r"\*\*", ".*")
            .replace(r"\*", "[^/]*")
            .replace(r"\?", "[^/]")
        )
        for path in paths
    )


def _globs(
    value: object, *, scalar: bool = False, absolute: bool = False
) -> tuple[re.Pattern[str], ...]:
    patterns: list[re.Pattern[str]] = []
    for item in _list(value, scalar=scalar):
        if not isinstance(item, str):
            raise TypeError("unsupported-runner-glob")
        prefix = "**/" if absolute and not item.startswith(("**/", "./")) else ""
        patterns.extend(_glob(prefix + item))
    return tuple(patterns)


def _local_input(universe: Universe, value: object, base: str, config_dir: str) -> str:
    path = _path(value, base, config_dir)
    if path not in universe.files:
        raise ValueError("missing-runner-input")
    return path


def _serialized(value: object) -> bool:
    if value is None:
        return False
    if is_mapping(value):
        return all(_serialized(x) for x in value.values())
    if is_object_list(value):
        return all(_serialized(x) for x in value)
    return isinstance(value, (str, bool, int, float))


def _known_reporters(value: object) -> bool:
    return all(
        (entry[0] if is_object_list(entry) and entry else entry) in _SAFE_REPORTERS
        and _serialized(entry)
        for entry in _list(value, scalar=True)
    )


def _vitest_config(
    universe: Universe,
    package: str,
    config: str | None,
    options: Mapping[str, object],
) -> _RunnerConfig:
    test = _table(options.get("test", {}))
    config_dir = parent_of(config) if config else package
    if (
        options.keys() - _VITEST_ROOT_KEYS
        or test.keys() - _VITEST_TEST_KEYS
        or options.get("plugins", []) != []
    ):
        raise ValueError("unsupported-runner-config")
    root = _path(options.get("root", "."), package, config_dir)
    directory = _path(test.get("dir", "."), root, config_dir)
    include = _globs(test["include"]) if "include" in test else None
    exclude = _globs(test.get("exclude", list(_VITEST_EXCLUDES)))
    native: set[str] = set()
    inputs = {
        _local_input(universe, value, root, config_dir)
        for field in ("setupFiles", "globalSetup", "snapshotSerializers")
        if field in test
        for value in _list(test[field], scalar=True)
    }
    if "snapshotEnvironment" in test:
        inputs.add(_local_input(universe, test["snapshotEnvironment"], root, config_dir))
    environment = test.get("environment", "node")
    if environment not in _SAFE_ENVIRONMENTS:
        if isinstance(environment, str) and environment.startswith("."):
            inputs.add(_local_input(universe, environment, root, config_dir))
        native.add("custom-runner-environment")
    aliases: dict[str, str | None] = {}
    if "resolve" in options:
        resolve = _table(options["resolve"])
        if resolve.keys() - {"alias"}:
            raise ValueError("unsupported-runner-config")
        for name, value in _table(resolve.get("alias", {})).items():
            if is_mapping(value):
                target = _path(value, root, config_dir)
                aliases[name] = target
            elif isinstance(value, str):
                aliases[name] = None
            else:
                raise ValueError("unsupported-runner-config")
    env_dir_value = options.get("envDir", ".")
    if env_dir_value is not False:
        env_dir = _path(env_dir_value, root, config_dir)
        inputs.update(
            path
            for path in universe.files
            if parent_of(path) == env_dir and path.rsplit("/", 1)[-1].startswith(".env")
        )
    if "browser" in test and _table(test["browser"]).get("enabled", False) is not False:
        native.add("vitest-browser")
    retry = test.get("retry", 0)
    if not (isinstance(retry, (int, float)) and not isinstance(retry, bool) and retry == 0) or (
        config and "flaky" in re.split(r"[._-]", config.rsplit("/", 1)[-1])
    ):
        native.add("runner-retry-or-flaky")
    if test.get("isolate", True) is not True or test.get("pool", "threads") not in (
        "threads",
        "forks",
    ):
        native.add("runner-shared-state")
    if test.get("dangerouslyIgnoreUnhandledErrors", False) is not False:
        native.add("runner-ignores-unhandled-errors")
    if "reporters" in test and not _known_reporters(test["reporters"]):
        native.add("custom-runner-reporter")
    if not _serialized(options):
        native.add("opaque-runner-options")
    return _RunnerConfig(
        directory, include, exclude, tuple(sorted(inputs)), tuple(sorted(native)), aliases
    )


def _playwright_config(
    universe: Universe,
    package: str,
    config: str | None,
    options: Mapping[str, object],
) -> _RunnerConfig:
    if options.keys() - _PLAYWRIGHT_KEYS:
        raise ValueError("unsupported-runner-config")
    directory = parent_of(config) if config else package
    test_dir = _path(options.get("testDir", "."), directory, directory)
    include = (
        _globs(options["testMatch"], scalar=True, absolute=True) if "testMatch" in options else None
    )
    exclude = (
        *_globs(options.get("testIgnore", []), scalar=True, absolute=True),
        *_glob("**/node_modules/**"),
    )
    inputs = tuple(
        sorted(
            {
                _local_input(universe, value, directory, directory)
                for field in ("globalSetup", "globalTeardown")
                if field in options
                for value in _list(options[field], scalar=True)
            }
        )
    )
    return _RunnerConfig(test_dir, include, exclude, inputs, ("playwright",), {})


def _aliases_resolved(
    universe: Universe,
    scan: TypeScriptDependencies,
    aliases: Mapping[str, str | None],
    consumers: Collection[str],
) -> bool:
    # Runner aliases add a resolution condition. The existing dependency graph is usable only
    # if its edges already contain the tracked paths this condition can select.
    pending = list(consumers)
    visited: set[str] = set()
    extensions = (*_SOURCE_EXTENSIONS, ".json")
    while pending:
        source = pending.pop()
        if source in visited:
            continue
        visited.add(source)
        facts = scan.sources.get(source)
        if facts is None:
            continue
        for dependency in facts.imports:
            pending.extend(dependency.targets)
            spec = re.split(r"[?#]", dependency.specifier, maxsplit=1)[0]
            matches = [name for name in aliases if spec == name or spec.startswith(name + "/")]
            if not matches:
                continue
            name = matches[0]
            replacement = aliases[name]
            if len(matches) != 1 or replacement is None:
                return False
            tail = spec[len(name) :].removeprefix("/")
            try:
                path = _join(replacement, tail) if tail else replacement
            except ValueError:
                return False
            if path in universe.files:
                if path not in dependency.targets:
                    return False
                continue
            if _join(path, "package.json") in universe.files:
                return False
            candidates = {
                candidate
                for stem in (path, _join(path, "index"))
                for ext in extensions
                if (candidate := stem + ext) in universe.files
            }
            if not candidates or not candidates.issubset(dependency.targets):
                return False
    return True


def _profile(
    universe: Universe,
    scan: TypeScriptDependencies,
    runner: str,
    package: str,
    config: str | None,
    roots: Collection[str],
) -> RunnerProfile:
    reason = None
    config_inputs = (config,) if config and config in universe.files else ()
    facts = scan.runner_facts.get(config) if config else None
    try:
        options = _table(facts.config_options if facts else None) if config else {}
        parse = _vitest_config if runner == "vitest" else _playwright_config
        parsed = parse(universe, package, config, options)
    except (ValueError, TypeError) as error:
        reason = "missing-runner-config" if config and not config_inputs else str(error)
        parsed = _RunnerConfig(
            package,
            None,
            _globs(list(_VITEST_EXCLUDES)),
            (),
            ("playwright",) if runner == "playwright" else (),
            {},
        )
    files: list[str] = []
    for path in sorted(universe.files):
        relative = _relative_to(path, parsed.directory)
        if relative is None or any(glob.fullmatch(relative) for glob in parsed.exclude):
            continue
        if runner == "playwright" and config is None:
            evidence = scan.runner_facts.get(path)
            if not evidence or evidence.runner != runner or _owner(path, roots) != package:
                continue
        elif parsed.include is None:
            if _DEFAULT_TEST.fullmatch(relative) is None:
                continue
        elif not any(glob.fullmatch(relative) for glob in parsed.include):
            continue
        files.append(path)
        if not path.endswith(_SOURCE_EXTENSIONS):
            reason = reason or "unsupported-runner-source"
        elif path not in scan.runner_facts:
            reason = reason or "runner-source-unavailable"
    if (
        not reason
        and parsed.aliases
        and not _aliases_resolved(universe, scan, parsed.aliases, (*files, *parsed.inputs))
    ):
        reason = "unresolved-runner-alias"
    return RunnerProfile(
        runner,
        package,
        config,
        tuple(files),
        tuple(sorted(set(config_inputs + parsed.inputs))),
        reason,
        parsed.native_reasons,
    )


def _config_name(path: str) -> str | None:
    name = path.rsplit("/", 1)[-1]
    stem, ext = posixpath.splitext(name)
    if ext not in _CONFIG_EXTENSIONS:
        return None
    for runner in ("vitest", "playwright"):
        if stem == runner + ".config" or (
            stem.startswith(runner + ".") and stem.endswith(".config")
        ):
            return runner
    return None


def _has_vitest(universe: Universe, package: str) -> bool:
    path = _join(package, "package.json")
    if path not in universe.files:
        return False
    try:
        manifest = object_of(json.loads, universe.repo.load_text(path))
    except (ValueError, OSError, UnicodeError, MeizelError):
        return False
    return is_mapping(manifest) and any(
        is_mapping(table := manifest.get(kind)) and "vitest" in table for kind in _DEPENDENCY_TABLES
    )


def discover_typescript_tests(
    universe: Universe,
    package_roots: Collection[str],
    scan: TypeScriptDependencies,
    *,
    explicit_configs: Collection[str] = (),
) -> TypeScriptTestCatalog:
    roots = set(package_roots) | {""}
    configs: dict[tuple[str, str], set[str]] = defaultdict(set)
    evidence: set[tuple[str, str]] = set()
    explicit = set(explicit_configs)
    for path in universe.files | explicit:
        facts = scan.runner_facts.get(path)
        package = _owner(path, roots)
        if facts and facts.runner:
            evidence.add((facts.runner, package))
        runner = _config_name(path)
        if (
            runner
            or path in explicit
            or (facts and facts.config_runner in ("vitest", "playwright"))
        ):
            configs[
                (
                    runner
                    or (
                        "playwright" if facts and facts.config_runner == "playwright" else "vitest"
                    ),
                    package,
                )
            ].add(path)
    evidence.update(("vitest", root) for root in roots if _has_vitest(universe, root))
    profiles: list[RunnerProfile] = []
    for runner, package in sorted(evidence | configs.keys()):
        paths = configs.get((runner, package), set())
        if not paths and runner == "vitest":
            for ext in _CONFIG_EXTENSIONS:
                vite = _join(package, "vite.config" + ext)
                if vite in universe.files:
                    paths = {vite}
                    break
        # Only the highest-priority standard basename is loaded by an implicit invocation.
        # Alternate names and explicitly requested paths keep independent identities.
        standard = [_join(package, runner + ".config" + ext) for ext in _CONFIG_EXTENSIONS]
        implicit = next((path for path in standard if path in paths), None)
        paths = {
            path for path in paths if path in explicit or path == implicit or path not in standard
        }
        for path in sorted(paths) if paths else (None,):
            profiles.append(_profile(universe, scan, runner, package, path, roots))
    memberships: dict[str, list[RunnerProfile]] = defaultdict(list)
    for profile in profiles:
        for path in profile.files:
            memberships[path].append(profile)
    native: dict[str, tuple[str, ...]] = {}
    for path, members in memberships.items():
        reasons = {reason for profile in members for reason in profile.native_reasons}
        facts = scan.runner_facts.get(path)
        if facts:
            reasons.update(facts.native_reasons)
        if len(members) > 1:
            reasons.add("multiple-runner-profiles")
        if reasons:
            native[path] = tuple(sorted(reasons))
    return TypeScriptTestCatalog(tuple(profiles), native)
