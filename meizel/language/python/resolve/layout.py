# Native import names come from project metadata or conventional package directories.
# Aliases retain physical source paths so normal graph rules apply.

from __future__ import annotations

import keyword
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import TypeGuard

from meizel.graph.model import MeizelError

__all__ = ["StandaloneProject", "project_markers", "standalone_projects"]


def _is_raw_dict(value: object) -> TypeGuard[dict[object, object]]:
    return isinstance(value, dict)


def _is_table(value: object) -> TypeGuard[dict[str, object]]:
    return _is_raw_dict(value) and all(isinstance(key, str) for key in value)


def _is_object_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


def _is_str_list(value: object) -> TypeGuard[list[str]]:
    return _is_object_list(value) and all(isinstance(item, str) for item in value)


def _table(value: object, key: str) -> object:
    return value.get(key) if _is_table(value) else None


# The manifest parser owns malformed root declarations; layout discovery defers to it.
def _standalone_roots(text: str) -> tuple[str, ...]:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return ()
    roots = _table(_table(document, "roles"), "standalone")
    if not _is_str_list(roots):
        return ()
    return tuple(roots)


def _wheel_packages(path: str, text: str) -> list[str] | None:
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise MeizelError(f"{path}: invalid standalone project metadata: {error}") from error
    backend = _table(_table(document, "build-system"), "build-backend")
    build = _table(_table(document, "tool"), "hatch")
    build = _table(build, "build")
    wheel = _table(_table(build, "targets"), "wheel")
    if backend != "hatchling.build" and (backend is not None or wheel is None):
        return None
    for options in (build, wheel):
        if _is_table(options) and any(
            key in options for key in ("sources", "force-include", "only-include")
        ):
            raise MeizelError(f"{path}: standalone wheel source rewrites are unsupported")
    value = _table(wheel, "packages")
    if not _is_str_list(value) or not value:
        raise MeizelError(f"{path}: standalone source requires nonempty Hatch wheel.packages")
    return value


def _valid_package_path(package: str) -> bool:
    relative = PurePosixPath(package)
    return (
        package == relative.as_posix()
        and not relative.is_absolute()
        and not any(part in {".", ".."} for part in relative.parts)
        and "\\" not in package
        and bool(relative.parts)
    )


def _package_path(
    project: str, marker: str, package: str, files: frozenset[str]
) -> tuple[str, str]:
    name = PurePosixPath(package).name
    valid_name = name.isascii() and name.isidentifier() and not keyword.iskeyword(name)
    if not _valid_package_path(package) or not valid_name:
        raise MeizelError(f"{marker}: invalid wheel package path {package!r}")
    if name in sys.stdlib_module_names or name in sys.builtin_module_names:
        raise MeizelError(
            f"{project}: native package alias {name!r} collides with the standard library"
        )
    physical = f"{project}/{package}"
    if not any(path.startswith(physical + "/") and path.endswith(".py") for path in files):
        raise MeizelError(f"{marker}: wheel package {package!r} has no Python source")
    return name, physical


def project_markers(files: frozenset[str], root_manifest: str) -> dict[str, str]:
    roots = _standalone_roots(root_manifest)
    markers: dict[str, str] = {}
    for path in sorted(files):
        directory, _, name = path.rpartition("/")
        if not any(path.startswith(root + "/") for root in roots):
            continue
        if name == "pyproject.toml":
            markers[directory] = path
        elif name.startswith("requirements") and name.endswith(".txt"):
            markers.setdefault(directory, path)
    # Requirement lists inside a project often describe several environments of that project.
    return {
        project: path
        for project, path in markers.items()
        if path.endswith("/pyproject.toml")
        or not any(project.startswith(other + "/") for other in markers)
    }


def _source_packages(project: str, files: frozenset[str]) -> list[str]:
    prefix = project + "/"
    packages = sorted(
        path.removeprefix(prefix).removesuffix("/__init__.py")
        for path in files
        if path.startswith(prefix) and path.endswith("/__init__.py")
    )
    src = [path for path in packages if path.startswith("src/") and path.count("/") == 1]
    return src or [
        path for path in packages if "/" not in path and path not in {"src", "tests", "test"}
    ]


@dataclass(frozen=True, slots=True)
class StandaloneProject:
    directory: str
    packages: tuple[tuple[str, str], ...]


def _project_directories(roots: tuple[str, ...], markers: Mapping[str, str]) -> list[str]:
    projects = sorted(markers)
    for root in roots:
        if not any(project == root or project.startswith(root + "/") for project in projects):
            raise MeizelError(f"{root}: standalone source has no explicit project metadata")
    for project in projects:
        if any(project.startswith(other + "/") for other in projects if other != project):
            raise MeizelError(f"{project}: nested standalone project ownership is ambiguous")
    return projects


def _owned_packages(
    project: str, marker: str, packages: list[str], files: frozenset[str], aliases: dict[str, str]
) -> tuple[tuple[str, str], ...]:
    top_names = {path.split("/", 1)[0].removesuffix(".py") for path in files}
    owned: list[tuple[str, str]] = []
    for package in packages:
        name, physical = _package_path(project, marker, package, files)
        if name in top_names or name in aliases:
            raise MeizelError(
                f"{project}: native package alias {name!r} collides with another owner"
            )
        aliases[name] = physical
        owned.append((name, physical))
    return tuple(owned)


def _check_orphans(files: frozenset[str], roots: tuple[str, ...], projects: list[str]) -> None:
    for path in files:
        if (
            path.endswith(".py")
            and any(path.startswith(root + "/") for root in roots)
            and not any(path.startswith(project + "/") for project in projects)
        ):
            raise MeizelError(f"{path}: standalone source has no owning project")


def standalone_projects(
    files: frozenset[str], root_manifest: str, markers: Mapping[str, str], texts: Mapping[str, str]
) -> tuple[StandaloneProject, ...]:
    roots = _standalone_roots(root_manifest)
    projects = _project_directories(roots, markers)
    _check_orphans(files, roots, projects)
    aliases: dict[str, str] = {}
    found: list[StandaloneProject] = []
    for project in projects:
        marker = markers[project]
        wheel = _wheel_packages(marker, texts[marker]) if marker in texts else None
        packages = _source_packages(project, files) if wheel is None else wheel
        owned = _owned_packages(project, marker, packages, files, aliases)
        found.append(StandaloneProject(project, owned))
    return tuple(found)
