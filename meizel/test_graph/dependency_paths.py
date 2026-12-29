"""Repository paths and synthetic nodes for consumption scopes."""

from __future__ import annotations

import posixpath
from collections.abc import Iterable


def within(path: str, directory: str) -> bool:
    return not directory or path == directory or path.startswith(directory + "/")


def path_owner(path: str, roots: Iterable[str]) -> str:
    return max((root for root in roots if within(path, root)), key=len, default="")


def scope_node(kind: str, path: str) -> str:
    # Git paths cannot contain a NUL, so collection nodes cannot shadow source files.
    return f"\0{kind}:{path}"


def file_at(directory: str, name: str) -> str:
    return f"{directory}/{name}" if directory else name


def local_path(directory: str, target: str) -> str | None:
    if target.startswith("/") or "\\" in target:
        return None
    path = posixpath.normpath(file_at(directory, target))
    return path if path != ".." and not path.startswith("../") else None


def input_file(path: str) -> str:
    return path.removeprefix("\0bytes:")
