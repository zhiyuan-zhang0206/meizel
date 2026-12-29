# The checker's process entry: the only code that asks where this checkout and this installation
# are. It parses one argv, opens the single repository handle every command is handed, and gives
# the command layer the two readers only a shell can hold (the roles manifest and a file the argv
# names). Everything below it takes those values.
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from meizel.budgets import limits
from meizel.cache_observation import dirty, observe, write_artifact
from meizel.checkout import GitRepo, read_roles, read_text, source_tree, toplevel
from meizel.contracts import cli
from meizel.frontend_deps import FrontendDepsError
from meizel.graph.model import MeizelError
from meizel.source_text import is_mapping, object_mapping

__all__ = ["main", "open_repository", "resolve_rust_binary"]


# The repository handle the commands are handed, over `root`. The entry owns this seat: a caller
# that needs the same handle (a test driving the CLI) opens it here instead of building its own.
def open_repository(root: Path, *, use_scan_cache: bool = True) -> GitRepo:
    return GitRepo(root, use_scan_cache=use_scan_cache)


# A target as argv typed it, resolved against the directory this entry resolved — the repository
# when `--repo` names one, the working directory otherwise — and expressed relative to `root`. Only
# the entry may resolve: a command below it holds neither the working directory nor the checkout
# root, so resolving there would repeat the read in every one of its seven call sites.
def relative_targets(root: Path, base: Path, *, lexical: bool = False) -> Callable[[str], str]:
    def relative(raw: str) -> str:
        # A changed link is itself a Git input. Preserve its name in snapshot queries.
        resolved = (
            Path(os.path.normpath(base.resolve() / raw)) if lexical else (base / raw).resolve()
        )
        try:
            rel = resolved.relative_to(root)
        except ValueError as error:
            raise MeizelError(f"{raw}: outside the repository {root}") from error
        return "" if str(rel) == "." else rel.as_posix()

    return relative


# What a test result depends on besides the files it reads: the interpreter, the platform and the
# values of the environment variables a repository declares under `[test-cache] env`.
def host_environment(declared: Sequence[str]) -> dict[str, str]:
    environment = {
        "python": sys.version,
        "implementation": sys.implementation.name,
        "platform": platform.system(),
        "machine": platform.machine(),
    }
    for name in declared:
        environment[f"env:{name}"] = os.environ.get(name, "")
    return environment


# The two namespace fields the entry reads. `parse_args` returns an `argparse.Namespace`, whose
# attributes are `Any`, so they are read once into typed values through the checker's own reader
# (`contracts.cli.read_args`, which also refuses a value of the wrong type).
@dataclass(frozen=True)
class _EntryOptions:
    jobs: int | None
    repo: Path | None
    no_cache: bool


# The interpreter the standard-library tables were judged on: which modules are the standard
# library's, and what each public name of a channel module reads (`meizel.language.python.surface`). A
# newer interpreter adds names no table has judged, so the checker refuses to answer there rather
# than judge them by a default.
SUPPORTED_PYTHON = (3, 12)


def unsupported_python(version: tuple[int, int]) -> str | None:
    if version == SUPPORTED_PYTHON:
        return None
    wanted = ".".join(map(str, SUPPORTED_PYTHON))
    return (
        f"the standard-library tables are judged on Python {wanted}; this is "
        f"{'.'.join(map(str, version))}, whose new names no table has judged — run meizel on {wanted}"
    )


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def resolve_rust_binary(
    *,
    explicit: str | None,
    scripts_dir: str | None,
    executable: str,
    which: Callable[[str], str | None],
    dev_binary: Path,
) -> Path | None:
    if explicit:
        path = Path(explicit)
        return path if _is_executable(path) else None
    candidates: list[Path] = []
    if scripts_dir:
        candidates.append(Path(scripts_dir) / "meizel-rs")
    if executable:
        candidates.append(Path(executable).parent / "meizel-rs")
    for candidate in candidates:
        if _is_executable(candidate):
            return candidate
    found = which("meizel-rs")
    if found:
        return Path(found)
    return dev_binary if _is_executable(dev_binary) else None


def _find_rust_binary() -> Path | None:
    return resolve_rust_binary(
        explicit=os.environ.get("MEIZEL_RS_BIN"),
        scripts_dir=sysconfig.get_path("scripts"),
        executable=sys.executable,
        which=shutil.which,
        dev_binary=Path(__file__).resolve().parent.parent
        / "rust"
        / "target"
        / "release"
        / "meizel-rs",
    )


def _rust_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("MEIZEL_TODAY", datetime.now(UTC).date().isoformat())
    return env


def _dispatch_rust(argv: Sequence[str], *, stream: bool = False) -> int | None:
    engine = os.environ.get("MEIZEL_ENGINE", "auto").strip().lower()
    if engine == "python":
        return None
    if engine not in {"auto", "rust"}:
        print(
            f"meizel: unknown MEIZEL_ENGINE={engine!r} (expected auto, rust, or python)",
            file=sys.stderr,
        )
        return 2
    binary = _find_rust_binary()
    if binary is None:
        if engine == "rust":
            print(
                "meizel: MEIZEL_ENGINE=rust requested, but meizel-rs binary was not found",
                file=sys.stderr,
            )
            return 2
        return None
    result = subprocess.run(  # noqa: S603
        [str(binary), *argv],
        env=_rust_env(),
        capture_output=not stream,
        text=True,
        check=False,
    )
    if result.stdout:
        sys.stdout.write(result.stdout)
    if result.stderr:
        sys.stderr.write(result.stderr)
    return result.returncode


def _version() -> str:
    try:
        return version("meizel")
    except PackageNotFoundError:
        # Running from a source checkout has no installed distribution metadata.
        project_file = Path(__file__).resolve().parent.parent / "pyproject.toml"
        document = object_mapping(tomllib.loads(project_file.read_text(encoding="utf-8")))
        project = document.get("project")
        value = project.get("version") if is_mapping(project) else None
        return value if isinstance(value, str) else "unknown"


# Run one checker command from argv and return the process exit status.
def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    args = cli.build_parser(_version() if "--version" in argv else None).parse_args(argv)
    if (refused := unsupported_python(sys.version_info[:2])) is not None:
        print(f"meizel: {refused}", file=sys.stderr)
        return 2
    options = cli.read_args(args, _EntryOptions)
    observe_args = cli.cache_observe_args(args)
    if observe_args is not None and (len(observe_args.child) < 2 or observe_args.child[0] != "--"):
        print("meizel: observe requires -- followed by a command", file=sys.stderr)
        return 2
    if (rust_status := _dispatch_rust(argv, stream=observe_args is not None)) is not None:
        return rust_status
    # The one place the processor count is read: below the entry, `jobs=None` is serial.
    jobs = options.jobs if options.jobs is not None else min(os.cpu_count() or 1, 8)
    args.jobs = jobs
    base = options.repo if options.repo is not None else Path.cwd()

    def open_command() -> tuple[GitRepo, cli.CommandDeps]:
        # The one repository seat of the command: this checkout, read through one value that the
        # commands are handed instead of a path they would build their own from. A command that
        # judges reads a snapshot of it (`repo.universe()`).
        repo = open_repository(
            options.repo if options.repo is not None else toplevel(base),
            use_scan_cache=not options.no_cache,
        )
        root = repo.root.resolve()
        deps = cli.CommandDeps(
            read_roles=read_roles,
            read_text=read_text,
            relative_target=relative_targets(root, base),
            changed_target=relative_targets(root, base, lexical=True),
            source_tree=source_tree,
            today=datetime.now(UTC).date().isoformat(),
            cache_package_target=relative_targets(root, root),
            cache_write=write_artifact,
            cache_dirty_tree=dirty,
            cache_read_binary=Path.read_bytes,
            cache_host_platform=lambda: (platform.system(), platform.machine()),
            cache_env_value=os.environ.get,
            budget_report=lambda call_base, paths, dirs, changed, as_json: limits.run_budgets_check(
                call_base, paths, root, dirs, changed=changed, as_json=as_json
            ),
        )
        return repo, deps

    try:
        if observe_args is not None:

            def capture() -> dict[str, object]:
                try:
                    repo, deps = open_command()
                    return cli.cache_boundary(repo, base, deps, observe_args)
                except FrontendDepsError as error:
                    raise MeizelError(str(error)) from error

            return observe(
                capture,
                (base / observe_args.junit).absolute(),
                base / observe_args.evidence_out,
                base / observe_args.cwd if observe_args.cwd is not None else None,
                observe_args.child[1:],
            )
        repo, deps = open_command()
        return cli.dispatch(repo, base, args, deps)
    except FrontendDepsError as error:
        print(f"meizel: {error}", file=sys.stderr)
        return 3
    except MeizelError as error:
        print(f"meizel: {error}", file=sys.stderr)
        return 2
