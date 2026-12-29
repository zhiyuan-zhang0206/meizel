"""Observe a caller's command and write CI artifacts atomically."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from meizel.graph.model import MeizelError


def write_artifact(path: Path, text: str) -> None:
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as file:
            temporary = Path(file.name)
            file.write(text)
        temporary.replace(path)
    except (OSError, UnicodeError) as error:
        raise MeizelError(f"{path}: cannot write output") from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_document(path: Path, document: Mapping[str, object]) -> None:
    write_artifact(path, json.dumps(document, sort_keys=True) + "\n")


def dirty(root: Path) -> bool:
    try:
        result = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=normal"],
            cwd=root,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise MeizelError("cannot read git worktree status") from error
    return bool(result.stdout)


def _signature(path: Path) -> tuple[int, int, int, int, int] | None:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def observe(
    capture: Callable[[], dict[str, object]],
    junit: Path,
    output: Path,
    cwd: Path | None,
    command: Sequence[str],
) -> int:
    def prepare_output() -> tuple[int, int, int, int, int] | None:
        if junit.resolve() == output.resolve() or (
            output.exists() and junit.exists() and output.samefile(junit)
        ):
            raise MeizelError("JUnit and evidence paths must be distinct")
        output.unlink(missing_ok=True)
        return _signature(junit)

    def finished_report(
        previous: tuple[int, int, int, int, int] | None,
    ) -> tuple[dict[str, object], bytes]:
        signature = _signature(junit)
        if signature is None or signature == previous:
            raise MeizelError("missing or unchanged JUnit report")
        after = capture()
        report = junit.read_bytes()
        if _signature(junit) != signature:
            raise MeizelError("JUnit report changed while observing it")
        return after, report

    before = None
    previous = None
    try:
        previous = prepare_output()
        before = capture()
    except (OSError, ValueError, MeizelError) as error:
        print(f"meizel: warning: cannot capture before boundary: {error}", file=sys.stderr)

    try:
        result = subprocess.run(command, cwd=cwd, check=False)  # noqa: S603
    except OSError as error:
        print(f"meizel: cannot start command: {command[0]}", file=sys.stderr)
        return 127 if isinstance(error, FileNotFoundError) else 126
    code = result.returncode if result.returncode >= 0 else 128 - result.returncode
    day = datetime.now(UTC).date().isoformat()
    if before is not None:
        try:
            after, report = finished_report(previous)
            write_document(
                output,
                {
                    "schema": "v2",
                    "before": before,
                    "after": after,
                    "exit_code": code,
                    "completed_day": day,
                    "report_digest": hashlib.sha256(report).hexdigest(),
                    "junit": os.fspath(junit),
                },
            )
        except (OSError, ValueError, MeizelError) as error:
            print(f"meizel: warning: cannot capture after boundary: {error}", file=sys.stderr)
    return code
