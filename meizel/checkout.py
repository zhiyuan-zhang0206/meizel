# The checkout this tool reads: git, the text of its files, and the plans applied to it.
#
# The effect shell of `meizel.graph.universe`: the universe holds what a checkout contains, this
# module is the only place that runs git against it, reads a file from it, or writes one back.
# `mode = "off"` in `meizel/meizel.toml` records that split.
# See meizel/docs/checker/purity.md.

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import sqlite3
import stat
import subprocess
import sys
from collections.abc import Callable, Collection, Generator, Mapping, Sequence
from contextlib import ExitStack, closing, contextmanager, suppress
from dataclasses import dataclass, field, replace
from functools import cache, partial
from pathlib import Path
from time import time_ns

from meizel.graph.model import MeizelError
from meizel.graph.universe import (
    MANIFEST,
    Checkout,
    EditPlan,
    SourceTree,
    Universe,
)
from meizel.installation import TOOLCHAIN_ENV, typescript_toolchain
from meizel.roles import parse_roles
from meizel.source_text import is_mapping, is_object_list, object_of, object_pairs
from meizel.test_graph import (
    InputClosure,
    derive_test_lanes,
    fact_cache_keys,
    hash_test_tree,
    input_closures,
    is_test_config_file,
    resolve_cached_raw_facts,
    resolve_test_checkout,
    scan_raw_test_facts,
)
from meizel.test_graph.dependencies import (
    DependencyReaders,
    DependencySnapshot,
    ImpactedFiles,
    ImpactQuery,
    PythonTestInputs,
    impacted_files,
)
from meizel.test_graph.impact import select_impacted_tests
from meizel.test_graph.model import (
    FileTestFacts,
    TestCheckout,
    TestGraphPolicy,
    TestGraphState,
    TestLanes,
    TestSelection,
)
from meizel.test_graph.runner_queries import (
    PreparedRun,
    RunRequest,
    TestQuery,
    prepare_run,
    python_test_inputs,
    query_tests,
)

POLICY_FILE = "meizel.policy.toml"

__all__ = [
    "GitRepo",
    "apply_plan",
    "lanes_at",
    "load_universe",
    "read_roles",
    "read_text",
    "roles_at",
    "select_tests_at",
    "source_tree",
    "toplevel",
    "tracked_files",
]


# The roles a checkout's root manifest declares: the parse is the model's (`meizel.roles`),
# the read is this shell's, so a module that only decides over roles never runs git.
def read_roles(repo: Checkout) -> Mapping[str, tuple[str, ...]]:
    path = repo.root / MANIFEST
    try:
        text = repo.load_text(MANIFEST)
    except OSError as error:
        raise MeizelError(f"{path}: cannot read the roles: {error}") from error
    return parse_roles(text, label=str(path))


# The roles of a repository root, for an entry point that has no checkout yet: the script or
# command that runs on this repository is the one place allowed to build one.
def roles_at(root: Path) -> Mapping[str, tuple[str, ...]]:
    return read_roles(GitRepo(root))


# The UTF-8 text of `rel` under `root`.
def read_text(root: Path, rel: str) -> str:
    return (root / rel).read_bytes().decode("utf-8")


def _run_node(producer: Path, payload: str) -> tuple[int, str, str]:
    # Fixed node argv with bounded heap and timeout against a tool-owned producer script.
    try:
        done = subprocess.run(  # noqa: S603
            ["node", "--max-old-space-size=4096", str(producer)],
            env={**os.environ, TOOLCHAIN_ENV: str(typescript_toolchain())},
            input=payload,
            capture_output=True,
            text=True,
            check=False,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise MeizelError(
            f"TypeScript compiler unavailable: {error}; install Node and the tool's locked package dependencies"
        ) from error
    return done.returncode, done.stdout, done.stderr


# This checkout's filesystem as a value: `pathlib` bound to the fields `meizel.graph.universe`
# declares, so a module that decides over a checkout reads it without importing this shell. Binding
# reads nothing, so a tree may name a root that does not exist yet and a test pins one to its fixture.
def source_tree(root: Path) -> SourceTree:
    return SourceTree(
        root=root,
        is_file=Path.is_file,
        is_dir=Path.is_dir,
        exists=Path.exists,
        resolve=Path.resolve,
        lexists=os.path.lexists,
        rglob=Path.rglob,
        read_bytes=Path.read_bytes,
        tracked=partial(tracked_files, root),
        roles=partial(roles_at, root),
        run_node=_run_node,
        toolchain=typescript_toolchain,
        scanner_identity=_comment_scanner_digest,
    )


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_text(path: Path, text: str) -> None:
    _write_bytes(path, text.encode("utf-8"))


def _mkdtemp(root: Path, prefix: str) -> Path:
    base = root.resolve().parent
    for idx in range(100_000):
        candidate = base / f".{prefix}{idx}"
        try:
            candidate.mkdir(mode=0o700)
            return candidate
        except FileExistsError:
            continue
    raise MeizelError("unable to allocate temporary directory")


def _rmtree(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        base = Path(dirpath)
        for name in filenames:
            with suppress(OSError):
                (base / name).unlink()
        for name in dirnames:
            sub = base / name
            with suppress(OSError):
                if sub.is_symlink():
                    sub.unlink()
                else:
                    sub.rmdir()
    with suppress(OSError):
        root.rmdir()


# Carry out a plan a command built: create its directories, then write, then delete.
def apply_plan(plan: EditPlan) -> None:
    for directory in plan.dirs:
        directory.mkdir(parents=True, exist_ok=True)
    for path, text in plan.writes.items():
        _write_text(path, text)
    for path, data in plan.byte_writes.items():
        _write_bytes(path, data)
    for path in plan.deletes:
        path.unlink()


@dataclass(frozen=True, slots=True)
class GitRepo:
    root: Path
    use_scan_cache: bool = True
    _memo: dict[str, object] = field(default_factory=dict[str, object], repr=False, compare=False)

    def has_file(self, rel: str) -> bool:
        return (self.root / rel).is_file()

    def load_text(self, rel: str, *, default: str | None = None) -> str:
        if default is not None and not (self.root / rel).is_file():
            return default
        return read_text(self.root, rel)

    def load_bytes(self, rel: str) -> bytes:
        return (self.root / rel).read_bytes()

    # This seat as a value: a module that only decides reads the checkout through it, and building
    # one reads nothing.
    @property
    def tree(self) -> SourceTree:
        return source_tree(self.root)

    def run_text(self, *args: str) -> str:
        # Fixed git argv against the checkout root without invoking a shell.
        result = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise MeizelError(f"git {args[0]} failed: {result.stderr.strip()}")
        return result.stdout

    def run_bytes(self, *args: str, stdin: bytes | None = None) -> bytes:
        # Fixed git argv for binary streams against the checkout root without invoking a shell.
        result = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), *args],
            input=stdin,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise MeizelError(
                f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}"
            )
        return result.stdout

    def default_base(self) -> str:
        # Resolves the branch point with origin/main using a fixed git merge-base argv.
        result = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), "merge-base", "HEAD", "origin/main"],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout.strip() if result.returncode == 0 else "HEAD"

    def show_optional_text(self, ref: str, path: str) -> str | None:
        # Reads a tracked blob from a git ref using a fixed git show argv after rejecting flag refs.
        if ref.startswith("-"):
            raise MeizelError(f"{ref}: not a git ref")
        result = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), "show", f"{ref}:{path}"],
            capture_output=True,
            text=True,
            check=False,
        )
        return result.stdout if result.returncode == 0 else None

    def show_bytes(self, ref: str, path: str) -> bytes:
        return self.run_text("show", f"{ref}:{path}").encode()

    def stage_all(self) -> None:
        self.run_bytes("add", "-A")

    def apply_plan(self, plan: EditPlan) -> None:
        apply_plan(plan)

    def grep_files(self, marker: str, suffixes: tuple[str, ...]) -> list[str]:
        # Lists tracked files containing a fixed marker via git grep without invoking a shell.
        specs = [f"*{s}" for s in suffixes] if suffixes else ["."]
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), "grep", "-l", "-F", "-e", marker, "--", *specs],
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode not in (0, 1):
            raise MeizelError(f"git grep failed: {done.stderr.strip()}")
        return sorted(p for p in done.stdout.splitlines() if p.endswith(suffixes))

    def grep_words(self, words: Collection[str], suffix: str) -> list[str]:
        # Lists tracked files with the given suffix that contain any of the words as a whole word,
        # via git grep with a fixed argv and without invoking a shell.
        if not words:
            return []
        patterns = [arg for word in sorted(words) for arg in ("-e", word)]
        done = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), "grep", "-l", "-w", "-F", *patterns, "--", f"*{suffix}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if done.returncode not in (0, 1):
            raise MeizelError(f"git grep failed: {done.stderr.strip()}")
        return sorted(done.stdout.splitlines())

    # The untracked files git does not ignore whose name ends in one of `suffixes`, and the manifests.
    def untracked_files(self, suffixes: tuple[str, ...]) -> tuple[str, ...]:
        # Lists non-ignored untracked files via fixed git ls-files argv without invoking a shell.
        result = subprocess.run(  # noqa: S603
            ["git", "-C", str(self.root), "ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            check=False,
            timeout=30,
        )
        if result.returncode != 0:
            raise MeizelError(
                f"git ls-files failed: {result.stderr.decode(errors='replace').strip()}"
            )
        candidates = [
            name
            for raw in result.stdout.split(b"\0")
            if raw
            and ((name := raw.decode()).endswith(suffixes) or name.rsplit("/", 1)[-1] == MANIFEST)
        ]
        if not candidates:
            return ()
        return tuple(sorted(set(_regular_paths(self.root, candidates, lstat=os.lstat))))

    def file_digests(self) -> dict[str, str]:
        if _common_git_dir(self.root) is None:
            return {}
        return _working_tree_digests(self.root)

    def scanner_digest(self) -> str:
        return _process_scanner_digest(self.root)

    def cache_get_many(self, keys: Collection[str]) -> dict[str, str]:
        unique = list(dict.fromkeys(keys))
        if not unique:
            return {}
        common = _common_git_dir(self.root)
        if common is None:
            return {}
        db_path = common / _CACHE_DB
        try:
            if not db_path.is_file():
                return {}
            with _cache_lock(db_path, fcntl.LOCK_SH):
                return _read_cache(db_path, json.dumps(unique))
        except (sqlite3.Error, OSError):
            return {}

    def cache_put_many(self, entries: Mapping[str, str], *, max_bytes: int | None = None) -> None:
        if not entries:
            return
        common = _common_git_dir(self.root)
        if common is None:
            return
        with suppress(sqlite3.Error, OSError):
            _write_cache(common / _CACHE_DB, entries, max_bytes=max_bytes or _cache_max_bytes())

    # The entries whose key starts with `prefix`, read from the same file as `cache_get_many`.
    def cache_items(self, prefix: str) -> dict[str, str]:
        common = _common_git_dir(self.root)
        if common is None:
            return {}
        db_path = common / _CACHE_DB
        if not db_path.is_file():
            return {}
        try:
            with (
                _cache_lock(db_path, fcntl.LOCK_SH),
                closing(sqlite3.connect(db_path, timeout=5.0)) as conn,
            ):
                rows = object_of(conn.execute(_CACHE_LIST_SQL, (len(prefix), prefix)).fetchall)
            return {str(key): str(val) for key, val in object_pairs(rows)}
        except (sqlite3.Error, OSError):
            return {}

    def cache_delete_many(self, keys: Collection[str]) -> None:
        common = _common_git_dir(self.root)
        if not keys or common is None:
            return
        db_path = common / _CACHE_DB
        if not db_path.is_file():
            return
        with (
            suppress(sqlite3.Error, OSError),
            _cache_lock(db_path, fcntl.LOCK_SH),
            closing(sqlite3.connect(db_path, timeout=5.0)) as conn,
        ):
            with conn:
                conn.executemany(_CACHE_DELETE_SQL, [(key,) for key in keys])
            if (
                _cache_pragma(conn, "PRAGMA freelist_count")
                * _cache_pragma(conn, "PRAGMA page_size")
                >= _MIB
            ):
                _reclaim_cache_pages(conn)

    def memo_get(self, key: str) -> object | None:
        return self._memo.get(key)

    def memo_put(self, key: str, value: object) -> None:
        if len(self._memo) >= 32_768:
            self._memo.clear()
        self._memo[key] = value

    # The file index of this checkout: the tracked regular files and the directories above them.
    # Built here, where the repository is read, so a caller holds the value instead of a path it
    # would rebuild the index from.
    def universe(self, *, include_untracked: bool = False) -> Universe:
        return load_universe(self.root, include_untracked=include_untracked, repo=self)

    def dependency_snapshot(self, *, base: bool = False) -> DependencySnapshot:
        universe = self.universe(include_untracked=not base)
        tracked = frozenset(self.tree.tracked())
        names = tracked if base else frozenset(self.tree.tracked(include_untracked=True))
        absent = names - universe.files
        directory_links = self._admitted_directory_links(universe, absent & tracked)
        unavailable = frozenset(
            path
            for path in absent - directory_links
            if base or self.tree.lexists(self.root / path) or self._redirected_parent(path)
        )
        return DependencySnapshot(
            universe, tracked & universe.files, unavailable, directory_links, base
        )

    def _redirected_parent(self, path: str) -> bool:
        directory = (self.root / path).parent
        while directory != self.root:
            if directory.is_symlink():
                return True
            directory = directory.parent
        return False

    def _admitted_directory_links(
        self, universe: Universe, candidates: frozenset[str]
    ) -> frozenset[str]:
        if not candidates:
            return frozenset()
        root = self.root.resolve()
        known: set[str] = set()
        for entry in self.run_bytes("ls-files", "--stage", "-z").split(b"\0"):
            meta, _, raw = entry.partition(b"\t")
            if not meta.startswith(b"120000 ") or not meta.endswith(b" 0"):
                continue
            path = raw.decode()
            link = self.root / path
            if path not in candidates or not link.is_symlink():
                continue
            try:
                target = link.resolve(strict=True).relative_to(root).as_posix()
            except (OSError, RuntimeError, ValueError):
                continue
            if ("" if target == "." else target) in universe.dirs:
                known.add(path)
        return frozenset(known)

    def impacted_files(
        self,
        changed: Sequence[str],
        language: str,
        base_ref: str | None,
        jobs: int | None,
        readers: DependencyReaders,
    ) -> ImpactedFiles:
        head = self.dependency_snapshot()
        old = None
        with ExitStack() as stack:
            if base_ref is not None and changed:
                with suppress(OSError, UnicodeError, MeizelError):
                    old = stack.enter_context(self.checkout(base_ref)).dependency_snapshot(
                        base=True
                    )
            return impacted_files(
                head,
                old,
                ImpactQuery(
                    changed, language, jobs, base_ref is not None, use_cache=self.use_scan_cache
                ),
                replace(readers, snapshot_digests=self.snapshot_digests),
            )

    def has_test_contracts(self, base_ref: str | None) -> bool:
        head = self.load_text(POLICY_FILE, default="")
        if "contract-edges" in head:
            return True
        return base_ref is not None and "contract-edges" in (
            self.show_optional_text(base_ref, POLICY_FILE) or ""
        )

    def _python_test_inputs(
        self, snapshot: DependencySnapshot, digests: Mapping[str, str] | None
    ) -> PythonTestInputs:
        universe = snapshot.universe
        repo = self if not snapshot.base else GitRepo(universe.root, use_scan_cache=False)
        if digests is None:
            return python_test_inputs(universe, repo.test_graph_state())
        admitted = {
            path: token
            for path, token in digests.items()
            if token.startswith("raw:")
            and (path in snapshot.tracked or path.endswith(".py") or is_test_config_file(path))
        }
        checkout, facts = _load_test_graph_state(repo.root, repo, digests=admitted)
        return python_test_inputs(universe, TestGraphState(checkout, facts, admitted))

    def query_runner_tests(
        self, query: ImpactQuery, base_ref: str | None, readers: DependencyReaders, *, listing: bool
    ) -> TestQuery:
        head = self.dependency_snapshot()
        old = None
        with ExitStack() as stack:
            if base_ref is not None and query.changed:
                with suppress(OSError, UnicodeError, MeizelError):
                    old = stack.enter_context(self.checkout(base_ref)).dependency_snapshot(
                        base=True
                    )
            return query_tests(
                head,
                old,
                replace(query, use_cache=self.use_scan_cache),
                replace(
                    readers,
                    python_tests=self._python_test_inputs,
                    snapshot_digests=self.snapshot_digests,
                ),
                listing=listing,
            )

    def prepare_test_run(self, request: RunRequest, readers: DependencyReaders) -> PreparedRun:
        if _common_git_dir(self.root) is None:
            raise MeizelError(f"{self.root}: the test cache needs a git checkout")
        head = self.dependency_snapshot()
        return prepare_run(
            head,
            replace(readers, python_tests=self._python_test_inputs),
            request,
            self.snapshot_digests(head),
            use_cache=self.use_scan_cache,
        )

    def snapshot_digests(
        self, snapshot: DependencySnapshot | None = None, *, observed_at_ns: int | None = None
    ) -> dict[str, str]:
        snapshot = self.dependency_snapshot() if snapshot is None else snapshot
        digests = _snapshot_regular_digests(
            self, snapshot.universe.files, time_ns() if observed_at_ns is None else observed_at_ns
        )
        for path in sorted(snapshot.directory_links):
            target = os.fsencode((self.root / path).readlink())
            digests[path] = f"link:{hashlib.sha256(target).hexdigest()}"
        return digests

    def test_lanes(self) -> TestLanes:
        return lanes_at(self.root, repo=self)

    # What each collectable test file reads, as the files whose content can change its result.
    def input_closures(self) -> dict[str, InputClosure]:
        state = self.test_graph_state()
        return input_closures(state.checkout, state.facts)

    # The test graph of this checkout with the content digest of every file in it: what a test's
    # cached result is keyed by. A directory that is not a git checkout has no digests to key by.
    def test_graph_state(self) -> TestGraphState:
        if _common_git_dir(self.root) is None:
            raise MeizelError(f"{self.root}: the test cache needs a git checkout")
        digests = _git_test_digests(self.root)
        checkout, facts = _load_test_graph_state(self.root, self, digests=digests)
        return TestGraphState(checkout=checkout, facts=facts, digests=digests)

    def select_tests(
        self, changed_paths: Sequence[str], *, base: str | None = None
    ) -> TestSelection:
        return select_tests_at(self.root, changed_paths, base=base, repo=self)

    @contextmanager
    def checkout(self, ref: str) -> Generator[GitRepo]:
        # The same seat over a detached checkout of `ref`, removed on exit: a caller compares two
        # trees by holding two seats, never by rebuilding one from a path it made.
        if ref.startswith("-"):
            raise MeizelError(f"{ref}: not a git ref")
        parent = _mkdtemp(self.root, "meizel-base-")
        target = parent / "base"
        try:
            self.run_bytes("worktree", "add", "--detach", str(target), ref)
            try:
                yield GitRepo(target, _memo=self._memo)
            finally:
                self.run_bytes("worktree", "remove", "--force", str(target))
        finally:
            _rmtree(parent)


def toplevel(cwd: Path) -> Path:
    # Fixed git argv and no shell: the directive covers this call, whose arguments are literals.
    result = subprocess.run(  # noqa: S603
        ["git", "-C", str(cwd), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise MeizelError(f"not inside a git checkout: {result.stderr.strip()}")
    return Path(result.stdout.strip())


# A path is regular when it is a file and no component between it and the root is a
# link: git tracks a path, not how it is reached, so a directory swapped for a link
# keeps its tracked children listed. `git ls-files` names are relative, so one `lstat`
# answers the file half (a link is not a regular file) and each directory's answer is
# remembered for one listing — the same rule as before without a `Path` per component
# per file (9.1k names: 0.63s -> 0.05s). The join is textual, and `git ls-files` emits
# only relative names, so this walk claims nothing about a name that leaves the root.
# These four are exactly the errors `Path.is_file()` answers "missing"
# for (`pathlib._IGNORED_ERRNOS` in 3.12) and it raises the rest, so a directory this
# user cannot read still fails the caller instead of quietly dropping a tracked file
# from every lint's file set. The reader is a parameter because that failure is a fault a
# test must cause and a root runner's disk cannot produce: a locked directory still opens
# for it, and gating the test on the uid would spend a skip site this tree may only remove.
_ABSENT = (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP)


def _regular_paths(
    root: Path, names: list[str], *, lstat: Callable[[str], os.stat_result]
) -> list[str]:
    root_text = str(root).rstrip("/") or "/"
    links: dict[str, bool] = {}
    kept: list[str] = []
    for name in names:
        full = f"{root_text}/{name}"
        try:
            mode = lstat(full).st_mode
        except OSError as error:
            if error.errno not in _ABSENT:
                raise
            continue
        if not stat.S_ISREG(mode):
            continue
        if _link_free(full.rsplit("/", 1)[0], root_text, links):
            kept.append(name)
    return kept


def _link_free(directory: str, root: str, links: dict[str, bool]) -> bool:
    chain: list[str] = []
    answer = links.get(directory)
    while answer is None:
        if directory == root:
            answer = True
            break
        parent = directory.rsplit("/", 1)[0]
        if parent == directory:
            answer = False
            break
        chain.append(directory)
        directory = parent
        answer = links.get(directory)
    for path in reversed(chain):
        answer = answer and not Path(path).is_symlink()
        links[path] = answer
    return answer


# Fixed Git argv and NUL framing preserve tracked names containing whitespace or newlines.
def tracked_files(
    repo_root: Path,
    *,
    include_untracked: bool = False,
    regular: bool = False,
    lstat: Callable[[str], os.stat_result] = os.lstat,
) -> list[str]:
    extra = ("--cached", "--others", "--exclude-standard") if include_untracked else ()
    result = subprocess.run(  # noqa: S603
        ["git", "-C", str(repo_root), "ls-files", "-z", *extra],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode != 0:
        raise MeizelError(f"git ls-files failed: {result.stderr.decode(errors='replace').strip()}")
    names = [path.decode() for path in result.stdout.split(b"\0") if path]
    if not regular:
        return names
    return _regular_paths(repo_root, names, lstat=lstat)


def load_universe(
    root: Path, *, include_untracked: bool = False, repo: GitRepo | None = None
) -> Universe:
    seat = repo if repo is not None else GitRepo(root)
    if include_untracked and _common_git_dir(root) is None:
        files = _walk_non_git_files(root)
    else:
        files = sorted(set(tracked_files(root, include_untracked=include_untracked, regular=True)))
    return Universe(seat, files)


_CACHE_DB = "meizel-scan-cache-v1.sqlite3"
# Holds roughly two to three large-repo snapshots alongside shared content-addressed
# comments:, pyimp:, pytest-facts: and pass: entries, with a per-clone disk budget.
_CACHE_DEFAULT_MAX_MB = 256
_CACHE_TOUCH_INTERVAL_S = 3600
_MIB = 1024 * 1024
_CACHE_DDL = (
    "CREATE TABLE scan_cache (k TEXT PRIMARY KEY, v TEXT NOT NULL, "
    "used_at INTEGER NOT NULL, sz INTEGER NOT NULL)"
)
_CACHE_LEGACY_GET_SQL = (
    "SELECT s.k, s.v FROM scan_cache AS s JOIN json_each(?) AS j ON s.k = j.value"
)
_CACHE_GET_SQL = (
    "SELECT s.k, s.v, (unixepoch() - s.used_at) > ? "
    "FROM scan_cache AS s JOIN json_each(?) AS j ON s.k = j.value"
)
_CACHE_TOUCH_SQL = (
    "UPDATE scan_cache SET used_at = unixepoch() WHERE k IN (SELECT value FROM json_each(?))"
)
_CACHE_PUT_SQL = (
    "INSERT OR REPLACE INTO scan_cache (k, v, used_at, sz) VALUES (?, ?, unixepoch(), ?)"
)
_CACHE_LIST_SQL = "SELECT k, v FROM scan_cache WHERE substr(k, 1, ?) = ?"
_CACHE_DELETE_SQL = "DELETE FROM scan_cache WHERE k = ?"
_CACHE_EVICT_SQL = (
    "SELECT rowid, sz FROM scan_cache WHERE (substr(k, 1, 5) = 'pass:' OR substr(k, 1, 10) = 'test-pass:') = ? "
    "ORDER BY used_at, rowid LIMIT 256"
)


def _cache_max_bytes() -> int:
    with suppress(ValueError):
        mib = int(os.environ.get("MEIZEL_SCAN_CACHE_MAX_MB", ""))
        if mib >= 1:
            return mib * _MIB
    return _CACHE_DEFAULT_MAX_MB * _MIB


def _cache_trim_target_bytes(max_bytes: int) -> int:
    return max(1, max_bytes * 3 // 4)


def _cache_file_bytes(db_path: Path) -> int:
    total = 0
    for path in (db_path, db_path.with_name(f"{db_path.name}-wal")):
        with suppress(FileNotFoundError):
            total += path.stat().st_size
    return total


@contextmanager
def _cache_lock(db_path: Path, mode: int) -> Generator[None]:
    # All SQLite connections hold a shared lock for their lifetime so a rebuild
    # cannot unlink WAL sidecars or replace the database under an open connection.
    lock_path = db_path.with_name(f"{db_path.name}.lock")
    with lock_path.open("ab") as lock:
        fcntl.flock(lock.fileno(), mode | fcntl.LOCK_NB)
        yield


def _cache_pragma(conn: sqlite3.Connection, sql: str) -> int:
    return int(conn.execute(sql).fetchone()[0])


def _read_cache(db_path: Path, keys: str) -> dict[str, str]:
    with closing(sqlite3.connect(db_path, timeout=0.5)) as conn:
        try:
            rows = conn.execute(_CACHE_GET_SQL, (_CACHE_TOUCH_INTERVAL_S, keys)).fetchall()
        except sqlite3.OperationalError:
            legacy = object_of(conn.execute(_CACHE_LEGACY_GET_SQL, (keys,)).fetchall)
            return {str(key): str(val) for key, val in object_pairs(legacy)}
        stale = [str(key) for key, _, touch in rows if touch]
        if stale:
            with suppress(sqlite3.Error, OSError), conn:
                conn.execute(_CACHE_TOUCH_SQL, (json.dumps(stale),))
    return {str(key): str(val) for key, val, _ in rows}


def _cache_row(key: str, value: str) -> tuple[str, str, int]:
    return key, value, len(key.encode("utf-8")) + len(value.encode("utf-8"))


def _cache_is_corrupt(error: sqlite3.DatabaseError) -> bool:
    primary_code = getattr(error, "sqlite_errorcode", 0) & 0xFF
    return primary_code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB)


def _write_cache(db_path: Path, entries: Mapping[str, str], *, max_bytes: int) -> None:
    with _cache_lock(db_path, fcntl.LOCK_SH):
        ready = _put_cache_entries(db_path, entries, max_bytes=max_bytes)
    if ready and _cache_file_bytes(db_path) <= max_bytes:
        return
    with _cache_lock(db_path, fcntl.LOCK_EX):
        # Another checkout can finish the repair or trim while we switch locks.
        if not ready and not _put_cache_entries(db_path, entries, max_bytes=max_bytes):
            _rebuild_cache_db(db_path, max_bytes)
            _put_cache_entries(db_path, entries, max_bytes=max_bytes)
        if _cache_file_bytes(db_path) > max_bytes:
            with closing(sqlite3.connect(db_path, timeout=0.5)) as conn:
                conn.execute("PRAGMA synchronous=NORMAL")
                _trim_cache_db(conn, db_path, max_bytes=max_bytes)
            if _cache_file_bytes(db_path) * 2 > max_bytes * 3:
                _rebuild_cache_db(db_path, max_bytes)


def _put_cache_entries(db_path: Path, entries: Mapping[str, str], *, max_bytes: int) -> bool:
    if not db_path.is_file() or _cache_file_bytes(db_path) > max_bytes * 2:
        return False
    try:
        with closing(sqlite3.connect(db_path, timeout=5.0)) as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(scan_cache)")}
            if not {"used_at", "sz"} <= columns or _cache_pragma(conn, "PRAGMA auto_vacuum") != 2:
                return False
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            with conn:
                conn.executemany(_CACHE_PUT_SQL, (_cache_row(k, v) for k, v in entries.items()))
    except sqlite3.DatabaseError as error:
        if _cache_is_corrupt(error):
            return False
        raise
    return True


def _salvage_cache_passes(db_path: Path, max_bytes: int) -> Generator[tuple[str, str, int]]:
    if not db_path.is_file():
        return
    # Range on the primary key avoids walking the legacy scan rows of a multi-GiB cache.
    with suppress(sqlite3.Error), closing(sqlite3.connect(db_path, timeout=0.5)) as source:
        remaining = _cache_trim_target_bytes(max_bytes)
        for key, value in source.execute(
            "SELECT k, v FROM scan_cache WHERE (k >= 'pass:' AND k < 'pass;') OR (k >= 'test-pass:' AND k < 'test-pass;') LIMIT 50000"
        ):
            row = _cache_row(str(key), str(value))
            remaining -= row[2]
            if remaining < 0:
                break
            yield row


def _rebuild_cache_db(db_path: Path, max_bytes: int) -> None:
    # The replacement contains only a bounded set of pass rows, so even a large old
    # database can be discarded with little spare disk.
    # The exclusive cache lock gives the temporary path one owner and lets a retry
    # reuse it after a process exits mid-rebuild.
    tmp_path = db_path.with_name(f".{db_path.name}.rebuild")
    try:
        tmp_path.unlink(missing_ok=True)
        with closing(sqlite3.connect(tmp_path, timeout=0.5)) as conn:
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(_CACHE_DDL)
            conn.execute("CREATE INDEX scan_cache_used_at ON scan_cache (used_at)")
            with conn:
                conn.executemany(_CACHE_PUT_SQL, _salvage_cache_passes(db_path, max_bytes))
            _trim_cache_db(conn, tmp_path, max_bytes=max_bytes)
        # Pre-upgrade callers have no flock. Leaving WAL mode requires SQLite's
        # exclusive lock, so an already-open legacy connection defers migration.
        wal_path = db_path.with_name(f"{db_path.name}-wal")
        if wal_path.exists():
            try:
                with closing(sqlite3.connect(db_path, timeout=0.5)) as source:
                    if source.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                        raise sqlite3.OperationalError("scan cache is still in use")
            except sqlite3.DatabaseError as error:
                if not _cache_is_corrupt(error):
                    raise
        for suffix in ("-wal", "-shm", "-journal"):
            db_path.with_name(f"{db_path.name}{suffix}").unlink(missing_ok=True)
        tmp_path.replace(db_path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _reclaim_cache_pages(conn: sqlite3.Connection) -> None:
    # Stepping the entire PRAGMA statement releases all free pages.
    conn.execute("PRAGMA incremental_vacuum").fetchall()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()


def _evict_cache_rows(conn: sqlite3.Connection, excess_bytes: int, *, pass_rows: bool) -> int:
    while excess_bytes > 0:
        victims: list[tuple[int]] = []
        for rowid, size in conn.execute(_CACHE_EVICT_SQL, (pass_rows,)):
            victims.append((int(rowid),))
            excess_bytes -= int(size)
            if excess_bytes <= 0:
                break
        if not victims:
            break
        conn.executemany("DELETE FROM scan_cache WHERE rowid = ?", victims)
    return excess_bytes


def _trim_cache_db(conn: sqlite3.Connection, db_path: Path, *, max_bytes: int) -> None:
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    _reclaim_cache_pages(conn)
    for _ in range(3):
        if _cache_file_bytes(db_path) <= max_bytes:
            return
        pages = _cache_pragma(conn, "PRAGMA page_count") - _cache_pragma(
            conn, "PRAGMA freelist_count"
        )
        active_bytes = pages * _cache_pragma(conn, "PRAGMA page_size")
        total_size = _cache_pragma(conn, "SELECT COALESCE(SUM(sz), 0) FROM scan_cache")
        ratio = max(1.0, active_bytes / max(total_size, 1))
        target_size = int(_cache_trim_target_bytes(max_bytes) / ratio)
        with conn:
            excess = _evict_cache_rows(conn, total_size - target_size, pass_rows=False)
        _reclaim_cache_pages(conn)
        if excess > 0 and _cache_file_bytes(db_path) > max_bytes:
            with conn:
                _evict_cache_rows(conn, excess, pass_rows=True)
            _reclaim_cache_pages(conn)


_COMMON_DIRS: dict[tuple[Path, int], Path] = {}


def _common_git_dir(root: Path) -> Path | None:
    try:
        ino = (root / ".git").lstat().st_ino
        resolved = root.resolve()
    except OSError:
        return None
    cached = _COMMON_DIRS.get((resolved, ino))
    if cached is not None:
        return cached
    # Resolves the checkout toplevel and shared git-common-dir via fixed git rev-parse argv.
    done = subprocess.run(  # noqa: S603
        [
            "git",
            "-C",
            str(root),
            "rev-parse",
            "--path-format=absolute",
            "--show-toplevel",
            "--git-common-dir",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    lines = done.stdout.splitlines() if done.returncode == 0 else []
    if len(lines) != 2:
        return None
    try:
        if Path(lines[0]).resolve() != resolved:
            return None
        common = Path(lines[1])
        if not common.is_dir():
            return None
    except OSError:
        return None
    _COMMON_DIRS[(resolved, ino)] = common
    return common


def _snapshot_fingerprint(meta: os.stat_result) -> list[int]:
    if not stat.S_ISREG(meta.st_mode):
        raise MeizelError("expected a regular snapshot input")
    return [
        meta.st_dev,
        meta.st_ino,
        meta.st_size,
        meta.st_mtime_ns,
        meta.st_ctime_ns,
        meta.st_mode & 0o111,
    ]


# Reuse only observations outside the same coarse-filesystem race window as the
# native snapshot reader. An open handle still determines readability and mode.
def _snapshot_regular_digests(
    repo: GitRepo, paths: Collection[str], observed_at_ns: int
) -> dict[str, str]:
    use_cache = repo.use_scan_cache
    key = f"pysnapshot:v1:{hashlib.sha256(os.fsencode(repo.root)).hexdigest()}"
    previous: Mapping[str, object] = {}
    if use_cache:
        loaded = repo.memo_get(key)
        if loaded is None and (value := repo.cache_get_many((key,)).get(key)) is not None:
            with suppress(ValueError, RecursionError):
                loaded = object_of(json.loads, value)
        if is_mapping(loaded):
            previous = loaded

    stable_before_ns = observed_at_ns - 2_000_000_000
    updates: dict[str, tuple[list[int], str]] = {}
    digests: dict[str, str] = {}
    for path in sorted(paths):
        with (repo.root / path).open("rb") as handle:
            fingerprint = _snapshot_fingerprint(os.fstat(handle.fileno()))
            stable = use_cache and stable_before_ns > max(fingerprint[3:5])
            entry = previous.get(path) if stable else None
            if (
                is_object_list(entry)
                and len(entry) == 2
                and fingerprint == entry[0]
                and isinstance(entry[1], str)
            ):
                token = entry[1]
            else:
                content = hashlib.file_digest(handle, "sha256").hexdigest()
                if _snapshot_fingerprint(os.fstat(handle.fileno())) != fingerprint:
                    raise MeizelError(f"{path}: snapshot input changed during read")
                token = f"raw:{content}:{fingerprint[-1]:o}"
            digests[path] = token
            if stable:
                updates[path] = (fingerprint, token)

    if use_cache:
        # Use lists in the memo so its representation matches decoded SQLite records.
        records = {path: [fingerprint, digest] for path, (fingerprint, digest) in updates.items()}
        if previous != records:
            repo.cache_put_many({key: json.dumps(records, separators=(",", ":"))})
        repo.memo_put(key, records)
    return digests


def _working_tree_digests(root: Path) -> dict[str, str]:
    # Reads git index blob SHAs and dirty working-tree paths via fixed git argv without a shell.
    staged = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "-s", "-z"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if staged.returncode != 0:
        return {}
    # Detects working-tree modifications (including racy-git entries) via fixed git diff-files argv.
    modified = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "diff-files", "--name-only", "-z"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if modified.returncode != 0:
        return {}
    digests: dict[str, str] = {}
    dirty: set[str] = {raw.decode() for raw in modified.stdout.split(b"\0") if raw}
    for record in staged.stdout.split(b"\0"):
        if not record:
            continue
        meta, sep, raw_path = record.partition(b"\t")
        if not sep:
            continue
        path = raw_path.decode()
        parts = meta.split()
        if len(parts) == 3 and parts[2] == b"0":
            digests[path] = f"git:{parts[1].decode()}"
        else:
            dirty.add(path)
    for path in dirty:
        try:
            data = (root / path).read_bytes()
        except OSError:
            digests.pop(path, None)
            continue
        digests[path] = f"raw:{hashlib.sha256(data).hexdigest()}"
    return digests


@cache
def _scanner_source_bytes() -> bytes:
    pkg_dir = Path(__file__).resolve().parent
    pieces: list[bytes] = []
    ver = sys.version_info
    pieces.append(f"py:{ver.major}.{ver.minor}.{ver.micro}\0".encode())
    sources = sorted(
        (path.relative_to(pkg_dir).as_posix(), path)
        for path in pkg_dir.rglob("*")
        if path.suffix in {".py", ".mjs"}
        and "tests" not in path.relative_to(pkg_dir).parts
        and "__pycache__" not in path.relative_to(pkg_dir).parts
        and path.is_file()
    )
    for rel, path in sources:
        pieces.append(rel.encode())
        pieces.append(b"\0")
        pieces.append(path.read_bytes())
        pieces.append(b"\0")
    return b"".join(pieces)


@cache
def _comment_scanner_digest() -> str:
    # CommentOptions carry every policy input to the comment parser. The checkout's full
    # policy would unnecessarily evict records when a replay only changes other rules.
    hasher = hashlib.sha256(_scanner_source_bytes())
    hasher.update(f"{sys.implementation.name}\0{sys.version}".encode())
    return hasher.hexdigest()


@cache
def _process_scanner_digest(root: Path) -> str:
    hasher = hashlib.sha256(_scanner_source_bytes())
    policy = root / POLICY_FILE
    if policy.is_file():
        hasher.update(b"policy\0")
        hasher.update(policy.read_bytes())
    return hasher.hexdigest()


_SKIP_WALK_DIRS = frozenset(
    {
        ".git",
        ".venv",
        ".worktrees",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "tmp",
        "dist",
        "build",
    }
)
_LANES_MEMO: dict[str, TestLanes] = {}


def _walk_non_git_files(root: Path) -> list[str]:
    found: list[str] = []
    stack: list[tuple[str, Path]] = [("", root)]
    while stack:
        rel_dir, abs_dir = stack.pop()
        with suppress(OSError):
            for entry in os.scandir(abs_dir):
                name = entry.name
                if name in _SKIP_WALK_DIRS or entry.is_symlink():
                    continue
                if name.startswith(".") and name != ".python-version":
                    continue
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if entry.is_dir(follow_symlinks=False):
                    stack.append((rel, Path(entry.path)))
                elif entry.is_file(follow_symlinks=False):
                    found.append(rel)
    return sorted(found)


def _git_test_digests(root: Path) -> dict[str, str]:
    # Lists non-ignored untracked test/config files via fixed git ls-files argv without a shell.
    digests = _working_tree_digests(root)
    others = subprocess.run(  # noqa: S603
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "-z"],
        capture_output=True,
        check=False,
        timeout=30,
    )
    if others.returncode == 0:
        for raw in others.stdout.split(b"\0"):
            rel = raw.decode(errors="replace") if raw else ""
            if rel and (rel.endswith(".py") or is_test_config_file(rel)):
                with suppress(OSError):
                    digests[rel] = f"raw:{hashlib.sha256((root / rel).read_bytes()).hexdigest()}"
    regular = set(_regular_paths(root, list(digests), lstat=os.lstat))
    return {k: v for k, v in digests.items() if k in regular}


def _load_test_graph_state(
    root: Path, repo: GitRepo, digests: dict[str, str] | None = None
) -> tuple[TestCheckout, dict[str, FileTestFacts]]:
    if _common_git_dir(root) is None:
        all_files = _walk_non_git_files(root)
        configs = {rel: read_text(root, rel) for rel in all_files if is_test_config_file(rel)}
        graph = TestGraphPolicy.from_policy_text(configs.get(POLICY_FILE))
        raw_map = {
            rel: scan_raw_test_facts(rel, read_text(root, rel), graph.pytester_native_tokens)
            for rel in all_files
            if rel.endswith(".py") and not rel.startswith(graph.excluded_prefixes)
        }
        return resolve_test_checkout(all_files, configs, raw_map)
    tree_digests = digests if digests is not None else _git_test_digests(root)
    all_files = sorted(tree_digests)
    configs = {rel: read_text(root, rel) for rel in all_files if is_test_config_file(rel)}
    graph = TestGraphPolicy.from_policy_text(configs.get(POLICY_FILE))
    py_files = [
        r for r in all_files if r.endswith(".py") and not r.startswith(graph.excluded_prefixes)
    ]
    keys = fact_cache_keys(_process_scanner_digest(root), py_files, tree_digests)
    raw_map, updates = resolve_cached_raw_facts(
        keys,
        repo.cache_get_many(keys.values()) if repo.use_scan_cache else {},
        partial(read_text, root),
        graph.pytester_native_tokens,
    )
    if repo.use_scan_cache:
        repo.cache_put_many(updates)
    return resolve_test_checkout(all_files, configs, raw_map)


def lanes_at(root: Path, *, repo: GitRepo | None = None) -> TestLanes:
    seat = repo if repo is not None else GitRepo(root)
    if _common_git_dir(root) is None:
        checkout, facts = _load_test_graph_state(root, seat)
        return derive_test_lanes(checkout, facts)
    digests = _git_test_digests(root)
    lanes_key = f"pytest-lanes:v1:{hash_test_tree(_process_scanner_digest(root), digests)}"
    if (memo := _LANES_MEMO.get(lanes_key)) is not None:
        return memo
    if (hit := seat.cache_get_many([lanes_key]).get(lanes_key)) is not None:
        decoded = TestLanes.decode(hit)
        _LANES_MEMO[lanes_key] = decoded
        return decoded
    checkout, facts = _load_test_graph_state(root, seat, digests=digests)
    lanes = derive_test_lanes(checkout, facts)
    seat.cache_put_many({lanes_key: lanes.encode()})
    _LANES_MEMO[lanes_key] = lanes
    return lanes


# Whether `ref` names a commit this seat can list: the one fact deleted-path recovery needs. A
# deleted path has no head tree to read, so its runtime impact comes from the base listing; without
# it the selection widens rather than guesses (`incomplete-impact`). The listing is a fixed git
# ls-tree argv, no shell.
def _base_facts_available(seat: GitRepo, ref: str) -> bool:
    listing = subprocess.run(  # noqa: S603
        ["git", "-C", str(seat.root), "ls-tree", "-r", "--name-only", "-z", ref],
        capture_output=True,
        check=False,
        timeout=30,
    )
    return listing.returncode == 0


def select_tests_at(
    root: Path,
    changed_paths: Sequence[str],
    *,
    base: str | None = None,
    repo: GitRepo | None = None,
) -> TestSelection:
    seat = repo if repo is not None else GitRepo(root)
    checkout, facts = _load_test_graph_state(root, seat)
    available = base is not None and _base_facts_available(seat, base)
    return select_impacted_tests(tuple(changed_paths), checkout, facts, base_available=available)
