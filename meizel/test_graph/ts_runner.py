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
_DEV_VITE_KEYS = frozenset({"server", "build", "preview"})
_VITEST_ROOT_KEYS = _DEV_VITE_KEYS | {
    "test",
    "root",
    "resolve",
    "envDir",
    "mode",
    "plugins",
    "oxc",
    "define",
    "base",
    "esbuild",
    "css",
    "clearScreen",
    "logLevel",
}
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
        "restoreMocks",
        "clearMocks",
        "mockReset",
        "unstubEnvs",
        "unstubGlobals",
        "css",
        "sequence",
        "deps",
        "alias",
        "coverage",
        "teardownTimeout",
    }
)
_SAFE_ENVIRONMENTS = ("node", "jsdom", "happy-dom", "edge-runtime")
_SAFE_REPORTERS = ("default", "verbose", "dot", "json", "junit", "tap", "tap-flat", "basic", "blob")


@dataclass(frozen=True, slots=True)
class _Collection:
    directory: str
    include: tuple[re.Pattern[str], ...] | None
    exclude: tuple[re.Pattern[str], ...]
    absolute_patterns: bool = False

    def contains(self, path: str) -> bool:
        relative = _relative_to(path, self.directory)
        if relative is None:
            return False
        subject = path if self.absolute_patterns else relative
        if any(glob.fullmatch(subject) for glob in self.exclude):
            return False
        if self.include is None:
            return _DEFAULT_TEST.fullmatch(relative) is not None
        return any(glob.fullmatch(subject) for glob in self.include)


@dataclass(frozen=True, slots=True)
class _RunnerConfig:
    collections: tuple[_Collection, ...]
    inputs: tuple[str, ...]
    native_reasons: tuple[str, ...]
    aliases: Mapping[str, str]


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
    marker = _table(value)
    repository_path = marker.get("$repoPath")
    if isinstance(repository_path, str):
        return _join("", repository_path or ".")
    anchored = marker.get("$configPath")
    if not isinstance(anchored, str):
        raise TypeError("unsupported-runner-config")
    return _join(config_dir, anchored)


def _list(value: object, *, scalar: bool = False) -> list[object]:
    if is_object_list(value):
        return value
    if scalar and (
        isinstance(value, str)
        or (is_mapping(value) and any(k in value for k in ("$configPath", "$repoPath", "$regex")))
    ):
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
        if absolute and is_mapping(item) and "$regex" in item:
            patterns.append(_playwright_regex(item))
            continue
        if not isinstance(item, str):
            raise TypeError("unsupported-runner-glob")
        prefix = "**/" if absolute and not item.startswith(("**/", "./")) else ""
        patterns.extend(_glob(prefix + item))
    return tuple(patterns)


def _playwright_regex(value: Mapping[str, object]) -> re.Pattern[str]:
    pattern, flags = value.get("$regex"), value.get("$flags")
    if (
        not isinstance(pattern, str)
        or flags not in ("", "i")
        or not pattern
        or "^" in pattern
        or "(?" in pattern.replace("(?:", "")
        or re.search(r"\\[1-9kpPuUwWsSdD]", pattern)
    ):
        raise ValueError("unsupported-runner-glob")
    try:
        return re.compile(f".*(?:{pattern}).*", re.ASCII | (re.IGNORECASE if flags == "i" else 0))
    except re.error as error:
        raise ValueError("unsupported-runner-glob") from error


def _local_input(universe: Universe, value: object, base: str, config_dir: str) -> str:
    path = _path(value, base, config_dir)
    if path not in universe.files:
        raise ValueError("missing-runner-input")
    return path


def _serialized(value: object) -> bool:
    if is_mapping(value):
        if any(key.startswith("$") for key in value):
            return set(value) in ({"$regex", "$flags"}, {"$repoPath"}, {"$configPath"})
        return all(_serialized(x) for x in value.values())
    if is_object_list(value):
        return all(_serialized(x) for x in value)
    return value is None or isinstance(value, (str, bool, int, float))


def _plugin(value: object) -> bool:
    if is_object_list(value):
        return all(_plugin(entry) for entry in value)
    if value is None or value is False:
        return True
    if not is_mapping(value):
        return False
    if value.keys() == {"$plugin"}:
        return True
    if not isinstance(value.get("name"), str) or value.keys() - {
        "name",
        "enforce",
        "apply",
        "transformIndexHtml",
        "configureServer",
        "configurePreviewServer",
        "writeBundle",
        "generateBundle",
        "closeBundle",
    }:
        return False
    apply = value.get("apply")
    if is_mapping(apply):
        apply = apply.get("$apply")
    if apply not in (None, "build", "serve") or ("apply" in value and apply is None):
        return False
    for name in value.keys() - {"name", "enforce", "apply"}:
        if name.startswith("configure"):
            if apply != "serve" or value[name] != {"$middlewareHook": True}:
                return False
        elif value[name] != {"$hook": True}:
            return False
        if name.endswith("Bundle") and apply != "build":
            return False
    return value.get("enforce") in (None, "pre", "post")


def _aliases(value: object, root: str, config_dir: str) -> Mapping[str, str]:
    if is_object_list(value):
        entries: list[tuple[str, object]] = []
        for entry in value:
            row = _table(entry)
            key = row.get("find")
            if row.keys() != {"find", "replacement"} or not isinstance(key, str):
                raise ValueError("unresolved-runner-alias")
            entries.append((key, row["replacement"]))
    else:
        entries = list(_table(value).items())
    aliases: dict[str, str] = {}
    for name, target in entries:
        if not name or name.endswith("/") or not is_mapping(target):
            raise ValueError("unresolved-runner-alias")
        aliases.setdefault(name, _path(target, root, config_dir))
    return aliases


def _merged_aliases(
    vite_alias: object, test_alias: object, root: str, config_dir: str
) -> Mapping[str, str]:
    vite_aliases = _aliases(vite_alias, root, config_dir)
    test_aliases = _aliases(test_alias, root, config_dir)
    if is_mapping(vite_alias) and is_mapping(test_alias):
        # Vite folds two alias objects without moving existing keys.
        aliases = {**vite_aliases, **test_aliases}
    else:
        # Its array merge puts test overrides before Vite aliases.
        aliases = dict(test_aliases)
        for name, target in vite_aliases.items():
            aliases.setdefault(name, target)
    return aliases


def _config_inputs(universe: Universe, values: object) -> tuple[str, ...]:
    return tuple(sorted({_local_input(universe, item, "", "") for item in _list(values)}))


def _public_config_options(raw: Mapping[str, object]) -> Mapping[str, object]:
    if raw.get("$configInvalid"):
        raise ValueError("unsupported-runner-config")
    return {name: value for name, value in raw.items() if not name.startswith("$")}


def _known_reporters(value: object) -> bool:
    return all(
        (entry[0] if is_object_list(entry) and entry else entry) in _SAFE_REPORTERS
        and _serialized(entry)
        for entry in _list(value, scalar=True)
    )


def _coverage_enabled(raw: object) -> bool:
    coverage = _table(raw)
    if "customProviderModule" in coverage or coverage.get("provider", "v8") not in (
        "v8",
        "istanbul",
    ):
        raise ValueError("unsupported-runner-config")
    return coverage.get("enabled", False) is not False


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
        or not _plugin(options.get("plugins", []))
        or not all(
            _serialized(value)
            for key, value in options.items()
            if key not in _DEV_VITE_KEYS | {"test", "plugins", "resolve"}
        )
        or not all(
            _serialized(value) for key, value in test.items() if key not in {"sequence", "alias"}
        )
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
    resolve = _table(options.get("resolve", {}))
    if resolve.keys() - {"alias", "dedupe"} or not all(
        _serialized(value) for key, value in resolve.items() if key != "alias"
    ):
        raise ValueError("unsupported-runner-config")
    aliases = _merged_aliases(resolve.get("alias", {}), test.get("alias", {}), root, config_dir)
    if "coverage" in test and _coverage_enabled(test["coverage"]):
        native.add("runner-coverage")
    if "sequence" in test:
        sequence = _table(test["sequence"])
        for field, value in sequence.items():
            if field == "sequencer":
                target = _table(value).get("$localRef")
                inputs.add(_local_input(universe, target, "", ""))
                native.add("custom-runner-sequencer")
            elif not _serialized(value):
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
    return _RunnerConfig(
        (_Collection(directory, include, exclude),),
        tuple(sorted(inputs)),
        tuple(sorted(native)),
        aliases,
    )


def _playwright_config(
    universe: Universe,
    package: str,
    config: str | None,
    options: Mapping[str, object],
) -> _RunnerConfig:
    directory = parent_of(config) if config else package
    projects = tuple(_table(item) for item in _list(options.get("projects", [{}])))
    names = {project["name"] for project in projects if isinstance(project.get("name"), str)}
    collections: list[_Collection] = []
    inputs: set[str] = set()
    for project in (options, *projects):
        for field in ("globalSetup", "globalTeardown"):
            if field in project:
                inputs.update(
                    _local_input(universe, value, directory, directory)
                    for value in _list(project[field], scalar=True)
                )
        if "name" in project and not isinstance(project["name"], str):
            raise ValueError("unsupported-runner-config")
        if "dependencies" in project and any(
            not isinstance(value, str) or value not in names
            for value in _list(project["dependencies"])
        ):
            raise ValueError("unsupported-runner-config")
        if "teardown" in project and (
            not isinstance(project["teardown"], str) or project["teardown"] not in names
        ):
            raise ValueError("unsupported-runner-config")
    for project in projects:
        effective = {**options, **project}
        if effective.get("respectGitIgnore", False) is not False:
            raise ValueError("unsupported-runner-config")
        test_dir = _path(effective.get("testDir", "."), directory, directory)
        include = (
            _globs(effective["testMatch"], scalar=True, absolute=True)
            if "testMatch" in effective
            else None
        )
        exclude = (
            *_globs(effective.get("testIgnore", []), scalar=True, absolute=True),
            *_glob("**/node_modules/**"),
        )
        collections.append(_Collection(test_dir, include, exclude, absolute_patterns=True))
    return _RunnerConfig(tuple(collections), tuple(sorted(inputs)), ("playwright",), {})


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
    helper_inputs: tuple[str, ...] = ()
    config_sources: tuple[str, ...] = ()
    try:
        raw = _table(facts.config_options if facts else None) if config else {}
        helper_inputs = _config_inputs(universe, raw.get("$configInputs", []))
        verified_sources = _config_inputs(universe, raw.get("$configSources", []))
        options = _public_config_options(raw)
        parse = _vitest_config if runner == "vitest" else _playwright_config
        parsed = parse(universe, package, config, options)
        config_sources = tuple(sorted(set(verified_sources + config_inputs)))
    except (ValueError, TypeError) as error:
        reason = "missing-runner-config" if config and not config_inputs else str(error)
        parsed = _RunnerConfig(
            (_Collection(package, None, _globs(list(_VITEST_EXCLUDES))),),
            (),
            ("playwright",) if runner == "playwright" else (),
            {},
        )
    files: list[str] = []
    for path in sorted(universe.files):
        if runner == "playwright" and config is None:
            evidence = scan.runner_facts.get(path)
            if not evidence or evidence.runner != runner or _owner(path, roots) != package:
                continue
        elif not any(collection.contains(path) for collection in parsed.collections):
            continue
        files.append(path)
        if not path.endswith(_SOURCE_EXTENSIONS):
            reason = reason or "unsupported-runner-source"
        elif path not in scan.runner_facts:
            reason = reason or "runner-source-unavailable"
    return RunnerProfile(
        runner,
        package,
        config,
        tuple(files),
        tuple(sorted(set(config_inputs + config_sources + helper_inputs + parsed.inputs))),
        reason,
        parsed.native_reasons,
        parsed.aliases,
        config_sources,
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
