from __future__ import annotations

import sys
import tomllib
from functools import cache
from pathlib import Path

from meizel.graph.model import MeizelError

# Where this installation is: the project whose environment installed the checker, whose Node package
# supplies the TypeScript compiler. The project is the directory that holds the environment
# (`<project>/.venv`), the layout `uv` and `python -m venv .venv` produce. Only that
# installation can choose the compiler. The repository being analyzed can declare source packages.
# See meizel/docs/frontend-deps.md.
TOOLCHAIN_ENV = "MEIZEL_TS_PACKAGE_DIR"


def project_root() -> Path:
    return Path(sys.prefix).resolve().parent


@cache
def typescript_toolchain() -> Path:
    root = project_root()
    policy = root / "meizel.policy.toml"
    if not policy.is_file():
        return root
    try:
        table = tomllib.loads(policy.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise MeizelError(f"{policy}: unreadable installation policy: {error}") from error
    section = table.get("typescript", {})
    if not isinstance(section, dict):
        return root
    explicit = section.get("toolchain-dir", [])
    if (
        not isinstance(explicit, list)
        or len(explicit) > 1
        or not all(isinstance(item, str) for item in explicit)
    ):
        raise MeizelError(f"{policy}: [typescript] toolchain-dir accepts one directory")
    if explicit:
        return root / explicit[0]
    legacy = section.get("package-dir", [])
    if isinstance(legacy, list) and len(legacy) == 1 and isinstance(legacy[0], str):
        return root / legacy[0]
    return root
