from __future__ import annotations

import hashlib
import os
import sqlite3
import subprocess
import sys
import tracemalloc
from collections.abc import Callable, Collection, Generator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path

import pytest

from meizel.allowances import Policy
from meizel.checkout import GitRepo
from meizel.graph.model import (
    OS_KINDS,
    Acquisition,
    AmbientKind,
    AnyCollaboratorSite,
    Code,
    EntropySite,
    EnumSubsetUse,
    Fact,
    FactKind,
    MeizelError,
    Patch,
    Problem,
    PurityItem,
    Restricted,
    Sources,
    TypeCastSite,
    Unless,
)
from meizel.graph.universe import Checkout, EditPlan, SourceTree, Universe
from meizel.language import CommentOptions, FileScan, frontend_of, scan_all
from meizel.language.python import (
    FixtureFunction,
    FixtureRequest,
    FixtureState,
    InputListAppend,
    PythonModules,
    PythonRecord,
    cached_module_imports,
    decode_record,
    encode_record,
    load_cached_sources,
    python_modules,
    python_record,
    python_reverse_closure,
    store_cached_sources,
)
from meizel.language.scan_codec import decode_file_scan, encode_file_scan


@dataclass
class _RecordingCheckout:
    inner: GitRepo
    loaded_bytes: list[str] = field(default_factory=list[str])
    cache_writes: list[str] = field(default_factory=list[str])
    node_runner: Callable[[Path, str], tuple[int, str, str]] | None = None

    @property
    def root(self) -> Path:
        return self.inner.root

    @property
    def tree(self) -> SourceTree:
        tree = self.inner.tree
        return replace(tree, run_node=self.node_runner) if self.node_runner is not None else tree

    def has_file(self, rel: str) -> bool:
        return self.inner.has_file(rel)

    def load_text(self, rel: str, *, default: str | None = None) -> str:
        return self.inner.load_text(rel, default=default)

    def load_bytes(self, rel: str) -> bytes:
        self.loaded_bytes.append(rel)
        return self.inner.load_bytes(rel)

    def run_text(self, *args: str) -> str:
        return self.inner.run_text(*args)

    def run_bytes(self, *args: str, stdin: bytes | None = None) -> bytes:
        return self.inner.run_bytes(*args, stdin=stdin)

    def default_base(self) -> str:
        return self.inner.default_base()

    def show_optional_text(self, ref: str, path: str) -> str | None:
        return self.inner.show_optional_text(ref, path)

    def show_bytes(self, ref: str, path: str) -> bytes:
        return self.inner.show_bytes(ref, path)

    def stage_all(self) -> None:
        self.inner.stage_all()

    def apply_plan(self, plan: EditPlan) -> None:
        self.inner.apply_plan(plan)

    def grep_files(self, marker: str, suffixes: tuple[str, ...]) -> list[str]:
        return self.inner.grep_files(marker, suffixes)

    def grep_words(self, words: Collection[str], suffix: str) -> list[str]:
        return self.inner.grep_words(words, suffix)

    def untracked_files(self, suffixes: tuple[str, ...]) -> tuple[str, ...]:
        return self.inner.untracked_files(suffixes)

    def file_digests(self) -> dict[str, str]:
        return self.inner.file_digests()

    def scanner_digest(self) -> str:
        return self.inner.scanner_digest()

    def cache_get_many(self, keys: Collection[str]) -> dict[str, str]:
        return self.inner.cache_get_many(keys)

    def cache_put_many(self, entries: Mapping[str, str]) -> None:
        self.cache_writes.extend(entries)
        self.inner.cache_put_many(entries)

    def memo_get(self, key: str) -> object | None:
        return self.inner.memo_get(key)

    def memo_put(self, key: str, value: object) -> None:
        self.inner.memo_put(key, value)

    def universe(self) -> Universe:
        base = self.inner.universe()
        return Universe(self, sorted(base.files))

    @contextmanager
    def checkout(self, ref: str) -> Generator[Checkout]:
        with self.inner.checkout(ref) as child:
            yield _RecordingCheckout(child)


def _init_git_repo(base: Path, files: Mapping[str, str]) -> Path:
    root = base / "repo"
    root.mkdir()
    # Fixed git init argv on a temporary directory without invoking a shell.
    subprocess.run(["git", "init", "--initial-branch=main", "-q", str(root)], check=True)  # noqa: S603
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    # Fixed git add argv on the temporary checkout without invoking a shell.
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)  # noqa: S603
    return root


def test_encode_decode_file_scan_round_trips_full_and_sparse_forms() -> None:
    minimal = FileScan("pkg/empty.py")
    encoded_minimal = encode_file_scan(minimal)
    assert encoded_minimal == '{"path":"pkg/empty.py"}'
    assert decode_file_scan(encoded_minimal, OS_KINDS) == minimal

    populated = FileScan(
        "pkg/full.py",
        facts=[
            Fact(
                "pkg/full.py",
                "pkg/dep.py",
                3,
                FactKind.IMPORT,
                ("run", "stop"),
                "from pkg.dep import run, stop",
            )
        ],
        restricted=[Restricted(7, "exec", "exec of source text")],
        patches=[Patch(9, "mock.patch", "pkg.dep.run", Code.FIRST_PARTY_PATCH, imported=True)],
        problems=[Problem(11, Code.UNRESOLVED_IMPORT, "unresolved import pkg.missing")],
        purity=[PurityItem(20, Code.IMPURE_CALL, "fn#open", "calls open", "inject reader")],
        enum_subsets=[EnumSubsetUse(22, "Color", ("RED", "BLUE"))],
        ambient=[Acquisition(28, AmbientKind.CLOCK, "time.time")],
        type_casts=[TypeCastSite(32, 11, "fn")],
        any_collaborators=[AnyCollaboratorSite(35, 8, "Box.run", "arg", "parameter")],
        symbols=(("Box", 34, 40), ("fn", 19, 33)),
        extra=PythonRecord(
            fixtures=FixtureState(
                defs={"db_conn"},
                requests=[
                    FixtureRequest(
                        "db_conn", 14, skip_self=False, requester_line=13, form="parameter"
                    ),
                    FixtureRequest(
                        "clean_tmp", 15, skip_self=True, requester_line=15, form="usefixtures"
                    ),
                    FixtureRequest("seed", 16, skip_self=False, requester_line=16, form="call"),
                    FixtureRequest("dyn", 17, skip_self=False, requester_line=17, form="lookup"),
                ],
                plugins=[("pkg.plugins", 2)],
                functions=[FixtureFunction("db_conn", 13, "db_conn", True, True)],
            ),
            imported={"pkg/dep.py"},
            input_appends=[InputListAppend(25, "collect", "items")],
            entropy=[EntropySite(30, "uuid.uuid4")],
            type_checking=(4, 5),
            deps=("pkg/dep.py",),
        ),
    )
    encoded = encode_file_scan(populated, encode_record)
    assert decode_file_scan(encoded, OS_KINDS, decode_record) == populated
    assert decode_file_scan(encoded, OS_KINDS) == replace(populated, extra=None)

    fake = FileScan("pkg/fake.py", ambient=[Acquisition(28, "envrion", "os.environ")])
    with pytest.raises(ValueError, match="unknown ambient kind 'envrion'"):
        decode_file_scan(encode_file_scan(fake), OS_KINDS)


def test_scan_all_hits_sqlite_cache_and_invalidates_on_same_length_edit(tmp_path: Path) -> None:
    root = _init_git_repo(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/b.py": "VALUE = 1\n",
            "pkg/a.py": "from pkg.b import VALUE\n",
        },
    )
    policy = Policy()
    sources = Sources()
    first_repo = _RecordingCheckout(GitRepo(root))
    first = scan_all(first_repo.universe(), sources, jobs=1, policy=policy)
    assert sorted(first_repo.loaded_bytes) == ["pkg/__init__.py", "pkg/a.py", "pkg/b.py"]
    assert (root / ".git" / "meizel-scan-cache-v1.sqlite3").is_file()

    second_repo = _RecordingCheckout(GitRepo(root))
    second = scan_all(second_repo.universe(), sources, jobs=1, policy=policy)
    assert second_repo.loaded_bytes == []
    assert second == first

    # Same-length unstaged edit exercises git diff-files working-tree digest invalidation.
    (root / "pkg/b.py").write_text("OTHER = 2\n", encoding="utf-8")
    (root / "pkg/a.py").write_text("from pkg.b import OTHER\n", encoding="utf-8")
    third_repo = _RecordingCheckout(GitRepo(root))
    third = scan_all(third_repo.universe(), sources, jobs=1, policy=policy)
    assert sorted(third_repo.loaded_bytes) == ["pkg/a.py", "pkg/b.py"]
    assert third["pkg/a.py"].facts[0].names == ("OTHER",)


# A cached scan whose file acquires a declared kind is decoded with the kinds the policy declares,
# so it is a hit; decoded with the standard library's alone, the entry would be refused as unknown
# and the file scanned again on every run.
def test_a_cached_scan_of_a_declared_kind_is_a_hit(tmp_path: Path) -> None:
    root = _init_git_repo(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/table.py": "registry = {}\n",
            "pkg/a.py": "from pkg.table import registry\n\nUSE = registry\n",
        },
    )
    policy = Policy(state_kinds=("registry",))
    sources = Sources(names={"pkg.table.registry": "registry"})
    first_repo = _RecordingCheckout(GitRepo(root))
    first = scan_all(first_repo.universe(), sources, jobs=1, policy=policy)
    assert [site.kind for site in first["pkg/a.py"].ambient] == ["registry"]

    second_repo = _RecordingCheckout(GitRepo(root))
    second = scan_all(second_repo.universe(), sources, jobs=1, policy=policy)
    assert second_repo.loaded_bytes == []
    assert second == first


def test_cross_file_patch_target_deps_invalidate_when_target_module_changes(
    tmp_path: Path,
) -> None:
    root = _init_git_repo(
        tmp_path,
        {
            "pkg/__init__.py": "",
            "pkg/target.py": "def run() -> int:\n    return 1\n",
            "pkg/tests/test_target.py": (
                "from unittest import mock\n"
                "import pkg.target\n"
                "def test_it() -> None:\n"
                '    mock.patch.object(pkg.target, "run")\n'
            ),
        },
    )
    policy = Policy()
    sources = Sources()
    initial = scan_all(GitRepo(root).universe(), sources, jobs=1, policy=policy)
    assert python_record(initial["pkg/tests/test_target.py"]).deps == ("pkg/target.py",)
    assert [p.code for p in initial["pkg/tests/test_target.py"].patches] == [Code.FIRST_PARTY_PATCH]
    assert initial["pkg/tests/test_target.py"].problems == []

    warm_repo = _RecordingCheckout(GitRepo(root))
    warm = scan_all(warm_repo.universe(), sources, jobs=1, policy=policy)
    assert warm_repo.loaded_bytes == []
    assert warm["pkg/tests/test_target.py"].problems == []

    # Modify only pkg/target.py; pkg/tests/test_target.py is untouched on disk and in the index.
    (root / "pkg/target.py").write_text("def renamed() -> int:\n    return 2\n", encoding="utf-8")
    after_repo = _RecordingCheckout(GitRepo(root))
    after = scan_all(after_repo.universe(), sources, jobs=1, policy=policy)
    assert "pkg/tests/test_target.py" in after_repo.loaded_bytes
    assert [p.code for p in after["pkg/tests/test_target.py"].problems] == [
        Code.MISSING_PATCH_TARGET
    ]


def test_sources_and_corrupt_sqlite_entries_degrade_gracefully(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, {"pkg/__init__.py": "", "pkg/a.py": "VALUE = 1\n"})
    policy = Policy()
    repo = GitRepo(root)
    universe = python_modules(repo.universe())

    sources = Sources(
        names={"os.environ": AmbientKind.ENVIRON},
        calls={"time.time": AmbientKind.CLOCK},
        uses=frozenset({"pkg/a.py"}),
        unless={"fn": Unless("clock", 0), "kw": Unless("now", None)},
    )
    key, miss = load_cached_sources(universe, "state-1", policy)
    assert key.startswith("sources:v1:")
    assert miss is None
    store_cached_sources(universe, key, sources)
    _, hit = load_cached_sources(universe, "state-1", policy)
    assert hit == sources
    _, sqlite_hit = load_cached_sources(python_modules(GitRepo(root).universe()), "state-1", policy)
    assert sqlite_hit == sources

    calls: list[str] = []

    def _compute(_u: PythonModules, path: str) -> dict[str, str]:
        calls.append(path)
        return {"x": "pkg.x"}

    assert cached_module_imports(universe, ["pkg/a.py"], _compute) == {"pkg/a.py": {"x": "pkg.x"}}
    assert calls == ["pkg/a.py"]
    assert cached_module_imports(universe, ["pkg/a.py"], _compute) == {"pkg/a.py": {"x": "pkg.x"}}
    assert calls == ["pkg/a.py"]

    repo.cache_put_many({key: "{not-json"})
    _, corrupted_sources = load_cached_sources(
        python_modules(GitRepo(root).universe()), "state-1", policy
    )
    assert corrupted_sources is None

    db_path = root / ".git" / "meizel-scan-cache-v1.sqlite3"
    for suffix in ("", "-wal", "-shm"):
        candidate = root / ".git" / f"meizel-scan-cache-v1.sqlite3{suffix}"
        if candidate.exists():
            candidate.unlink()
    db_path.write_bytes(b"corrupt sqlite header bytes")
    recovered = scan_all(GitRepo(root).universe(), Sources(), jobs=1, policy=policy)
    assert set(recovered) == {"pkg/__init__.py", "pkg/a.py"}


# More files than the parallel threshold (200), so that a pool would be used if `jobs` allowed one.
def _wide_files() -> dict[str, str]:
    return {"pkg/__init__.py": "", **{f"pkg/m{i}.py": "VALUE = 1\n" for i in range(250)}}


# Below the entry a library caller that names no worker count gets one process: every file is read
# here. A worker pool reads its files in children, so this process would record none of them. The
# first test shows the probe can tell the two apart; the others pin `jobs=None` as serial.
def test_a_pool_reads_the_files_in_its_children_not_in_this_process(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, _wide_files())
    probe = _RecordingCheckout(GitRepo(root))
    scan_all(probe.universe(), Sources(), jobs=2, policy=Policy())
    assert len(probe.loaded_bytes) < len(_wide_files())


def test_scanning_without_a_worker_count_runs_in_this_process(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, _wide_files())
    probe = _RecordingCheckout(GitRepo(root))
    scan_all(probe.universe(), Sources(), jobs=None, policy=Policy())
    assert sorted(probe.loaded_bytes) == sorted(_wide_files())


def test_the_reverse_closure_without_a_worker_count_reads_in_this_process(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, _wide_files())
    probe = _RecordingCheckout(GitRepo(root))
    closure = python_reverse_closure(probe.universe(), ["pkg/m0.py"], jobs=None)
    assert closure == frozenset({"pkg/m0.py"})
    assert sorted(probe.loaded_bytes) == sorted(_wide_files())


def test_comment_cache_reuses_and_repairs_sqlite_entries(tmp_path: Path) -> None:
    root = _init_git_repo(
        tmp_path, {"a.py": "# guide docs/intro.md\n# comment\nx = 1\n", "b.py": "y = (\n"}
    )
    repo = GitRepo(root)
    scanner = frontend_of("a.py", Policy()).scan_comments
    paths = ["a.py", "b.py"]
    opts = CommentOptions(link_prefix="guide")
    first = scanner(repo.universe(), paths, opts, 1)
    assert len(first["a.py"].blocks) == len(first["a.py"].links) == 1
    assert first["b.py"].problems[0].code is Code.CODE_COMMENT

    warm = _RecordingCheckout(GitRepo(root))
    assert scanner(warm.universe(), paths, opts, 1) == first
    assert warm.cache_writes == []

    entries = repo.cache_items("comments:")
    assert len(entries) == 2
    key = next(key for key in entries if key.endswith(":a.py"))
    malformed = '{"blocks":null,"links":[],"problems":[]}'
    checksum = hashlib.sha256(f"{key}\n{malformed}".encode()).hexdigest()
    repo.cache_put_many({key: f"{checksum}\n{malformed}"})
    repaired = _RecordingCheckout(GitRepo(root))
    assert scanner(repaired.universe(), paths, opts, 1) == first
    assert repaired.cache_writes == [key]
    assert repo.cache_items("comments:") == entries

    new_rule = replace(opts, inline_directives=("# comment",))
    assert scanner(GitRepo(root).universe(), paths, new_rule, 1)["a.py"].blocks == ()
    (root / "a.py").write_text("x = 1\n")
    edited = _RecordingCheckout(GitRepo(root))
    assert scanner(edited.universe(), paths, opts, 1)["a.py"].links == ()
    assert len(edited.cache_writes) == 1
    assert edited.cache_writes[0].endswith(":a.py")


def test_parallel_comment_scans_merge_hits_and_misses(tmp_path: Path) -> None:
    files = _wide_files()
    root = _init_git_repo(tmp_path, files)
    opts = CommentOptions()
    scanner = frontend_of("pkg/m0.py", Policy()).scan_comments
    repo = GitRepo(root)
    hits = ["pkg/m0.py", "pkg/m1.py"]
    first = scanner(repo.universe(), hits, opts, 1)
    parallel = _RecordingCheckout(GitRepo(root))
    scans = scanner(parallel.universe(), list(files), opts, 2)
    assert scans.keys() == files.keys()
    assert {path: scans[path] for path in hits} == first
    assert len(parallel.cache_writes) == len(files) - len(hits)
    assert all(scan.blocks == scan.links == scan.problems == () for scan in scans.values())


def test_warm_typescript_comments_require_the_compiler(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, {"a.ts": "// legacy comment\nconst x = 1;\n"})
    scanner = frontend_of("a.ts", Policy()).scan_comments
    repo = GitRepo(root)
    options = CommentOptions()
    first = scanner(repo.universe(), ["a.ts"], options, 1)
    assert len(first["a.ts"].blocks) == 1

    requests: list[str] = []

    def observe(producer: Path, request: str) -> tuple[int, str, str]:
        requests.append(request)
        return repo.tree.run_node(producer, request)

    warm = _RecordingCheckout(GitRepo(root), node_runner=observe)
    assert scanner(warm.universe(), ["a.ts"], options, 1) == first
    assert len(requests) == 1
    assert '"sources": {}' in requests[0]
    assert warm.cache_writes == []

    def missing(_producer: Path, _request: str) -> tuple[int, str, str]:
        return 1, "", "Cannot find module 'typescript'"

    broken = _RecordingCheckout(GitRepo(root), node_runner=missing)
    with pytest.raises(MeizelError, match=r"compiler failed: .* no installed dependencies"):
        scanner(broken.universe(), ["a.ts"], options, 1)


def test_comment_cache_hashes_large_sources_with_bounded_memory(tmp_path: Path) -> None:
    source = f'# retained comment\nvalue = "{"x" * (256 * 1024)}"\n'
    files = dict.fromkeys((f"m{i}.py" for i in range(96)), source)
    root = _init_git_repo(tmp_path, files)
    universe = GitRepo(root).universe()
    scanner = frontend_of("m0.py", Policy()).scan_comments
    tracemalloc.start()
    try:
        scans = scanner(universe, list(files), CommentOptions(), 1)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(scans) == len(files)
    assert all(len(scan.blocks) == 1 for scan in scans.values())
    assert peak < 16 * 1024 * 1024


@pytest.fixture
def scan_cache(tmp_path: Path) -> tuple[GitRepo, Path]:
    root = _init_git_repo(tmp_path, {})
    return GitRepo(root), root / ".git" / "meizel-scan-cache-v1.sqlite3"


def _scan_entries(prefix: str, count: int) -> dict[str, str]:
    return {f"{prefix}:{idx}": "汉" * 2000 for idx in range(count)}


def _cache_disk_bytes(db_path: Path) -> int:
    wal = db_path.with_name(f"{db_path.name}-wal")
    return db_path.stat().st_size + (wal.stat().st_size if wal.exists() else 0)


def test_cache_trims_disk_and_keeps_recently_used_rows(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    max_bytes = 128 * 1024
    old = _scan_entries("old", 14)
    repo.cache_put_many(old, max_bytes=max_bytes)
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("UPDATE scan_cache SET used_at = unixepoch() - 7200")
    assert repo.cache_get_many(["old:0"]) == {"old:0": old["old:0"]}
    with closing(sqlite3.connect(db_path)) as conn:
        assert (
            conn.execute(
                "SELECT unixepoch() - used_at FROM scan_cache WHERE k = 'old:0'"
            ).fetchone()[0]
            < 60
        )

    recent = _scan_entries("recent", 8)
    repo.cache_put_many(recent, max_bytes=max_bytes)
    hits = repo.cache_get_many([*old, *recent])
    assert hits["old:0"] == old["old:0"]
    assert recent.items() <= hits.items()
    assert len(hits) < len(old) + len(recent)
    assert _cache_disk_bytes(db_path) <= max_bytes


def test_trim_preserves_pass_results_before_scan_rows(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    max_bytes = 128 * 1024
    passes = _scan_entries("pass", 6)
    repo.cache_put_many(passes, max_bytes=max_bytes)
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("UPDATE scan_cache SET used_at = unixepoch() - 7200")
    rows = _scan_entries("scan", 20)
    repo.cache_put_many(rows, max_bytes=max_bytes)
    assert repo.cache_get_many(passes) == passes
    assert len(repo.cache_get_many(rows)) < len(rows)
    assert _cache_disk_bytes(db_path) <= max_bytes


def test_cache_migrates_legacy_database_and_salvages_pass_results(
    scan_cache: tuple[GitRepo, Path],
) -> None:
    repo, db_path = scan_cache
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("CREATE TABLE scan_cache (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID")
        conn.executemany(
            "INSERT INTO scan_cache VALUES (?, ?)",
            {"pass:old": "ok", **_scan_entries("old", 50)}.items(),
        )
    assert repo.cache_get_many(["pass:old"]) == {"pass:old": "ok"}
    max_bytes = 128 * 1024
    assert _cache_disk_bytes(db_path) > 2 * max_bytes

    repo.cache_put_many({"scan:new": "answer"}, max_bytes=max_bytes)
    assert repo.cache_get_many(["pass:old", "old:0", "scan:new"]) == {
        "pass:old": "ok",
        "scan:new": "answer",
    }
    with closing(sqlite3.connect(db_path)) as conn:
        assert conn.execute("PRAGMA auto_vacuum").fetchone() == (2,)
        assert {row[1] for row in conn.execute("PRAGMA table_info(scan_cache)")} == {
            "k",
            "v",
            "used_at",
            "sz",
        }
    assert _cache_disk_bytes(db_path) <= max_bytes


def test_cache_recovers_on_write_after_corrupt_header(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    db_path.write_bytes(b"corrupt sqlite header bytes")
    assert repo.cache_get_many(["scan:new"]) == {}
    repo.cache_put_many({"scan:new": "answer"})
    assert repo.cache_get_many(["scan:new"]) == {"scan:new": "answer"}


@pytest.mark.parametrize(
    ("value", "keeps_large_row"), [("1", False), ("invalid", True), ("0", True), ("-1", True)]
)
def test_cache_size_environment(
    scan_cache: tuple[GitRepo, Path], value: str, keeps_large_row: bool
) -> None:
    repo, db_path = scan_cache
    # The child starts with the configured environment at the cache boundary.
    subprocess.run(  # noqa: S603
        [sys.executable, str(Path(__file__).resolve())],
        cwd=repo.root,
        env={**os.environ, "MEIZEL_SCAN_CACHE_MAX_MB": value},
        check=True,
    )
    assert ("scan:large" in repo.cache_get_many(["scan:large"])) is keeps_large_row
    assert (_cache_disk_bytes(db_path) > 1024 * 1024) is keeps_large_row


def test_cache_delete_reclaims_pruned_pages(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    rows = _scan_entries("pass", 300)
    repo.cache_put_many(rows, max_bytes=8 * 1024 * 1024)
    before = _cache_disk_bytes(db_path)
    repo.cache_delete_many([key for key in rows if key != "pass:0"])
    assert repo.cache_items("pass:") == {"pass:0": rows["pass:0"]}
    assert _cache_disk_bytes(db_path) < before - 1024 * 1024


def test_cache_defers_migration_while_legacy_wal_is_open(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    with closing(sqlite3.connect(db_path)) as legacy:
        legacy.execute("PRAGMA journal_mode=WAL")
        legacy.execute("CREATE TABLE scan_cache (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        with legacy:
            legacy.execute("INSERT INTO scan_cache VALUES ('pass:old', 'ok')")
        repo.cache_put_many({"scan:new": "answer"})
        assert legacy.execute("SELECT k, v FROM scan_cache").fetchall() == [("pass:old", "ok")]
        assert repo.cache_get_many(["scan:new"]) == {}

    repo.cache_put_many({"scan:new": "answer"})
    assert repo.cache_get_many(["pass:old", "scan:new"]) == {
        "pass:old": "ok",
        "scan:new": "answer",
    }


def test_cache_rebuilds_oversized_current_schema(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    repo.cache_put_many({"pass:old": "ok", **_scan_entries("scan", 60)}, max_bytes=1024 * 1024)
    max_bytes = 128 * 1024
    assert _cache_disk_bytes(db_path) > 2 * max_bytes
    repo.cache_put_many({"scan:new": "answer"}, max_bytes=max_bytes)
    assert repo.cache_get_many(["pass:old", "scan:0", "scan:new"]) == {
        "pass:old": "ok",
        "scan:new": "answer",
    }
    assert _cache_disk_bytes(db_path) <= max_bytes


def test_trim_retains_pass_rows_when_they_fit_the_budget(scan_cache: tuple[GitRepo, Path]) -> None:
    repo, db_path = scan_cache
    max_bytes = 128 * 1024
    passes = _scan_entries("pass", 15)
    repo.cache_put_many(passes, max_bytes=max_bytes)
    assert _cache_disk_bytes(db_path) <= max_bytes
    assert _cache_disk_bytes(db_path) > max_bytes * 3 // 4
    rows = _scan_entries("scan", 10)
    repo.cache_put_many(rows, max_bytes=max_bytes)
    assert repo.cache_get_many(passes) == passes
    assert repo.cache_get_many(rows) == {}
    assert _cache_disk_bytes(db_path) <= max_bytes


if __name__ == "__main__":
    GitRepo(Path()).cache_put_many({"scan:large": "x" * (2 * 1024 * 1024)})


@pytest.mark.skipif(os.name != "posix", reason="requires Unix file fingerprints")
def test_checkout_snapshot_invalidates_cached_bytes_and_mode(tmp_path: Path) -> None:
    root = _init_git_repo(tmp_path, {"input.txt": "old"})
    path = root / "input.txt"
    original = path.stat()
    fresh = GitRepo(root).snapshot_digests(observed_at_ns=original.st_ctime_ns)
    assert not GitRepo(root).cache_items("pysnapshot:v1:")
    stable = original.st_ctime_ns + 5_000_000_000
    first = GitRepo(root).snapshot_digests(observed_at_ns=stable)
    assert first["input.txt"] == f"raw:{hashlib.sha256(b'old').hexdigest()}:0"
    assert first == fresh
    assert len(GitRepo(root).cache_items("pysnapshot:v1:")) == 1
    assert GitRepo(root).snapshot_digests(observed_at_ns=stable) == first

    path.write_text("new", encoding="utf-8")
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    edited = GitRepo(root).snapshot_digests()
    assert edited["input.txt"] == f"raw:{hashlib.sha256(b'new').hexdigest()}:0"
    assert edited == GitRepo(root, use_scan_cache=False).snapshot_digests()
    path.chmod(0o755)
    executable = GitRepo(root).snapshot_digests()
    assert executable["input.txt"] == f"raw:{hashlib.sha256(b'new').hexdigest()}:111"
    assert executable == GitRepo(root, use_scan_cache=False).snapshot_digests()
