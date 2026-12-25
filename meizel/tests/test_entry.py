"""Tests for meizel-rs binary discovery and MEIZEL_ENGINE dispatch."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from meizel.entry import resolve_rust_binary
from meizel.tests.synthetic import RepoFactory


def _make_executable(path: Path, body: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _make_non_executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o644)
    return path


def test_resolve_rust_binary_prefers_explicit_override(tmp_path: Path) -> None:
    explicit = _make_executable(tmp_path / "explicit" / "meizel-rs")
    scripts = _make_executable(tmp_path / "scripts" / "meizel-rs")
    exe_bin = _make_executable(tmp_path / "venv" / "bin" / "meizel-rs")
    which_bin = _make_executable(tmp_path / "path" / "meizel-rs")
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")

    found = resolve_rust_binary(
        explicit=str(explicit),
        scripts_dir=str(scripts.parent),
        executable=str(exe_bin.parent / "python"),
        which=lambda _name: str(which_bin),
        dev_binary=dev_bin,
    )
    assert found == explicit


def test_resolve_rust_binary_explicit_invalid_does_not_fall_through(tmp_path: Path) -> None:
    scripts = _make_executable(tmp_path / "scripts" / "meizel-rs")
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")
    non_exec = _make_non_executable(tmp_path / "explicit" / "meizel-rs")

    for explicit in (str(tmp_path / "missing" / "meizel-rs"), str(non_exec)):
        found = resolve_rust_binary(
            explicit=explicit,
            scripts_dir=str(scripts.parent),
            executable=str(tmp_path / "venv" / "bin" / "python"),
            which=lambda _name: str(scripts),
            dev_binary=dev_bin,
        )
        assert found is None


def test_resolve_rust_binary_prefers_sysconfig_scripts(tmp_path: Path) -> None:
    scripts = _make_executable(tmp_path / "scripts" / "meizel-rs")
    exe_bin = _make_executable(tmp_path / "venv" / "bin" / "meizel-rs")
    which_bin = _make_executable(tmp_path / "path" / "meizel-rs")
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")

    found = resolve_rust_binary(
        explicit=None,
        scripts_dir=str(scripts.parent),
        executable=str(exe_bin.parent / "python"),
        which=lambda _name: str(which_bin),
        dev_binary=dev_bin,
    )
    assert found == scripts


def test_resolve_rust_binary_falls_back_to_executable_parent(tmp_path: Path) -> None:
    _make_non_executable(tmp_path / "scripts" / "meizel-rs")
    exe_bin = _make_executable(tmp_path / "venv" / "bin" / "meizel-rs")
    which_bin = _make_executable(tmp_path / "path" / "meizel-rs")
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")

    for scripts_dir in (None, "", str(tmp_path / "scripts")):
        found = resolve_rust_binary(
            explicit="",
            scripts_dir=scripts_dir,
            executable=str(exe_bin.parent / "python"),
            which=lambda _name: str(which_bin),
            dev_binary=dev_bin,
        )
        assert found == exe_bin


def test_resolve_rust_binary_prefers_which_over_dev_fallback(tmp_path: Path) -> None:
    which_bin = _make_executable(tmp_path / "path" / "meizel-rs")
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")

    found = resolve_rust_binary(
        explicit=None,
        scripts_dir=str(tmp_path / "empty-scripts"),
        executable=str(tmp_path / "empty-venv" / "bin" / "python"),
        which=lambda _name: str(which_bin),
        dev_binary=dev_bin,
    )
    assert found == which_bin


def test_resolve_rust_binary_falls_back_to_dev_binary_or_none(tmp_path: Path) -> None:
    dev_bin = _make_executable(tmp_path / "repo" / "rust" / "target" / "release" / "meizel-rs")

    found = resolve_rust_binary(
        explicit=None,
        scripts_dir=None,
        executable=str(tmp_path / "empty-venv" / "bin" / "python"),
        which=lambda _name: None,
        dev_binary=dev_bin,
    )
    assert found == dev_bin

    missing = resolve_rust_binary(
        explicit=None,
        scripts_dir=None,
        executable=str(tmp_path / "empty-venv" / "bin" / "python"),
        which=lambda _name: None,
        dev_binary=tmp_path / "absent" / "meizel-rs",
    )
    assert missing is None


def _run_meizel(
    root: Path,
    *args: str,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "meizel.tests.languages.check_probe", "--repo", str(root), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_engine_python_bypasses_explicit_and_path_rust_binary(
    make_repo: RepoFactory, tmp_path: Path
) -> None:
    root = make_repo({"pkg/__init__.py": "", "pkg/a.py": "VALUE = 1\n", "pkg/meizel.toml": ""})
    stub = _make_executable(
        tmp_path / "bin" / "meizel-rs",
        "#!/bin/sh\necho STUB_INVOKED\nexit 99\n",
    )
    git = shutil.which("git")
    assert git is not None
    (stub.parent / "git").symlink_to(git)
    env = {
        "PATH": str(stub.parent),
        "MEIZEL_ENGINE": "python",
        "MEIZEL_RS_BIN": str(stub),
    }
    result = _run_meizel(root, "check", env=env)
    assert result.returncode == 0, result.stderr
    assert "STUB_INVOKED" not in result.stdout
    assert "meizel: ok" in result.stdout


def test_engine_rust_runs_explicit_override_and_rejects_missing(
    make_repo: RepoFactory, tmp_path: Path
) -> None:
    root = make_repo({"pkg/__init__.py": "", "pkg/a.py": "VALUE = 1\n", "pkg/meizel.toml": ""})
    stub = _make_executable(
        tmp_path / "explicit-meizel-rs",
        "#!/bin/sh\necho STUB_OUT\necho STUB_ERR >&2\nexit 42\n",
    )
    base_env = {**os.environ, "MEIZEL_ENGINE": "rust"}

    ran = _run_meizel(root, "check", env={**base_env, "MEIZEL_RS_BIN": str(stub)})
    assert ran.returncode == 42
    assert ran.stdout == "STUB_OUT\n"
    assert ran.stderr == "STUB_ERR\n"

    missing = _run_meizel(
        root, "check", env={**base_env, "MEIZEL_RS_BIN": str(tmp_path / "missing-meizel-rs")}
    )
    assert missing.returncode == 2
    assert "meizel-rs binary was not found" in missing.stderr

    unknown = _run_meizel(root, "check", env={**os.environ, "MEIZEL_ENGINE": "bogus"})
    assert unknown.returncode == 2
    assert "unknown MEIZEL_ENGINE='bogus'" in unknown.stderr
