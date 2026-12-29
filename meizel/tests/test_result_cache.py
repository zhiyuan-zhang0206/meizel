"""The test result cache: what a key is made of, what is never cached, and the commands around it."""

from __future__ import annotations

import json
import platform
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from meizel.entry import host_environment, main, open_repository
from meizel.tests.runner_cache_fixture import plan_evidence, write_receipt
from meizel.tests.synthetic import RepoFactory, commit, git

PYPROJECT = '[tool.pytest.ini_options]\ntestpaths = ["tests", "pkg/**/tests"]\n'
ROLES = '[roles]\napplication = ["pkg"]\ntests = ["tests"]\n'
POLICY = (
    "[test-graph]\n"
    'native-fixtures = ["db_url"]\n'
    'global-files = ["settings.cfg"]\n'
    'frontend-prefixes = ["ui/"]\n'
    'doc-dirs = ["docs"]\n'
    "[test-cache]\n"
    'uncacheable-markers = ["network"]\n'
)
SOURCES = {
    "pyproject.toml": PYPROJECT,
    "meizel.policy.toml": POLICY,
    "meizel.toml": ROLES,
    "uv.lock": "# lock\n",
    "settings.cfg": "x = 1\n",
    "ui/app.tsx": "export {}\n",
    "docs/guide.md": "# guide\n",
    "README.md": "# readme\n",
    "pkg/__init__.py": "",
    "pkg/calc.py": "def double(x: int) -> int:\n    return x * 2\n",
    "pkg/other.py": "VALUE = 1\n",
    "scripts/tool.py": "VALUE = 1\n",
    "pkg/data/table.csv": "a,b\n",
    "pkg/tests/__init__.py": "",
    "pkg/tests/conftest.py": "import pytest\n",
    "pkg/tests/test_calc.py": (
        "from pkg.calc import double\ndef test_double() -> None:\n    assert double(3) == 6\n"
    ),
    "pkg/tests/test_resource.py": (
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def test_table() -> None:\n    assert (ROOT / 'data' / 'table.csv').read_text()\n"
    ),
    "tests/test_scratch.py": (
        "def test_scratch(tmp_path) -> None:\n"
        "    (tmp_path / 'a.txt').write_text('x')\n"
        "    assert (tmp_path / 'a.txt').read_text()\n"
    ),
    "tests/test_repo_read.py": (
        "from pathlib import Path\n"
        "def test_reads() -> None:\n    assert Path('README.md').read_text()\n"
    ),
    "tests/test_db.py": "def test_db(db_url: str) -> None:\n    assert db_url\n",
    "tests/test_slow.py": (
        "import pytest\n@pytest.mark.network\ndef test_slow() -> None:\n    pass\n"
    ),
}


def cached(root: Path, capsys: pytest.CaptureFixture[str], *args: str) -> dict:
    with TemporaryDirectory(dir=root.parent) as temporary:
        if args[0] == "plan":
            files = sorted(path.relative_to(root).as_posix() for path in root.rglob("test_*.py"))
            args = (
                *args,
                *plan_evidence(
                    Path(temporary), "pytest", ".", "pyproject.toml", files, ["uv.lock"]
                ),
            )
        assert main(["--repo", str(root), "--jobs", "1", "test-cache", *args]) == 0
    return json.loads(capsys.readouterr().out)


def receipt_for_plan(
    path: Path, plan_file: Path, report: Path, *, mode: str = "selected", exit_code: int = 0
) -> list[str]:
    plan = json.loads(plan_file.read_text(encoding="utf-8"))
    receipt = write_receipt(path, plan, [report], mode=mode, exit_code=exit_code)
    return ["--junit", str(report), "--receipt", str(receipt)]


def junit(path: Path, passed: list[str], failed: list[str] = []) -> Path:  # noqa: B006
    cases = "".join(
        f'<testcase classname="{t.removesuffix(".py").replace("/", ".")}" name="t" file="{t}"/>'
        for t in passed
    ) + "".join(
        f'<testcase classname="{t.removesuffix(".py").replace("/", ".")}" name="t" file="{t}">'
        "<failure message='x'/></testcase>"
        for t in failed
    )
    path.write_text(f"<testsuites><testsuite>{cases}</testsuite></testsuites>", encoding="utf-8")
    return path


def test_a_closure_is_exactly_what_selection_would_run_for_each_file(
    make_repo: RepoFactory,
) -> None:
    root = make_repo(SOURCES)
    repo = open_repository(root)
    state = repo.test_graph_state()
    closures = repo.input_closures()
    unbounded = {test for test, closure in closures.items() if closure.unbounded is not None}
    for path in sorted(state.checkout.all_files):
        selected = set(repo.select_tests([path]).tests) - unbounded
        inverse = {t for t, c in closures.items() if path in c.files and t not in unbounded}
        assert selected == inverse, path


def test_what_a_test_reads_decides_whether_its_inputs_are_bounded(make_repo: RepoFactory) -> None:
    root = make_repo(SOURCES)
    repo = open_repository(root)
    state = repo.test_graph_state()
    closures = repo.input_closures()
    assert closures["pkg/tests/test_calc.py"].unbounded is None
    assert closures["pkg/tests/test_calc.py"].files >= {"pkg/calc.py", "uv.lock", "settings.cfg"}
    assert "scripts/tool.py" not in closures["pkg/tests/test_calc.py"].files
    assert "scripts/tool.py" in closures["tests/test_scratch.py"].files
    assert "pkg/data/table.csv" in closures["pkg/tests/test_resource.py"].files
    assert closures["pkg/tests/test_resource.py"].unbounded is None
    assert closures["tests/test_scratch.py"].unbounded is None
    unanchored = closures["tests/test_repo_read.py"]
    assert unanchored.unbounded == "unanchored-read:tests/test_repo_read.py"
    assert unanchored.files == state.checkout.all_files


def test_reading_a_path_selection_cannot_see_does_not_change_what_selection_does(
    make_repo: RepoFactory,
) -> None:
    root = make_repo(SOURCES)
    repo = open_repository(root)
    assert "tests/test_repo_read.py" in repo.test_lanes().static
    assert "tests/test_repo_read.py" not in repo.select_tests(["pkg/calc.py"]).tests
    assert "tests/test_repo_read.py" in repo.select_tests(["tests/test_repo_read.py"]).tests


def test_a_plan_follows_the_content_of_a_closure_and_nothing_else(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    first = cached(root, capsys, "plan")
    assert first["skippable"] == []
    keys = first["keys"]
    assert isinstance(keys, dict)
    assert first["uncacheable"] == {
        "tests/test_repo_read.py": "unanchored-read:tests/test_repo_read.py",
        "tests/test_slow.py": "marker:network",
    }
    (root / "scripts/tool.py").write_text("VALUE = 2\n", encoding="utf-8")
    unrelated = cached(root, capsys, "plan")["keys"]
    assert isinstance(unrelated, dict)
    assert unrelated["pkg/tests/test_calc.py"] == keys["pkg/tests/test_calc.py"]
    assert "tests/test_repo_read.py" not in unrelated
    (root / "pkg/calc.py").write_text("def double(x: int) -> int:\n    return 2 * x\n", "utf-8")
    edited = cached(root, capsys, "plan")["keys"]
    assert isinstance(edited, dict)
    assert edited["pkg/tests/test_calc.py"] != keys["pkg/tests/test_calc.py"]
    assert edited["tests/test_scratch.py"] == unrelated["tests/test_scratch.py"]


def test_the_environment_the_arguments_and_the_lane_are_part_of_the_key(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    base = cached(root, capsys, "plan")["keys"]
    assert isinstance(base, dict)
    other = cached(root, capsys, "plan", "--env", "IMAGE=b")["keys"]
    assert other["pkg/tests/test_calc.py"] != base["pkg/tests/test_calc.py"]
    behavior = (
        "--pytest-arg=--test-environment=static",
        "--pytest-arg=-W",
        "--pytest-arg=error::pytest.PytestUnhandledThreadExceptionWarning",
        "--pytest-arg=-m",
        "--pytest-arg=slow",
        "--pytest-arg=-o",
        "--pytest-arg=junit_family=xunit1",
    )
    configured = cached(root, capsys, "plan", *behavior)
    assert configured["decision"] == "SELECTED"
    assert configured["keys"]["pkg/tests/test_calc.py"] != base["pkg/tests/test_calc.py"]
    different_order = cached(root, capsys, "plan", *behavior[3:], *behavior[:3])
    assert different_order["invocation"] != configured["invocation"]
    scheduled = cached(
        root,
        capsys,
        "plan",
        "--pytest-arg=-q",
        "--pytest-arg=-n4",
        "--pytest-arg=--dist=loadfile",
        *behavior,
        "--pytest-arg=--splits",
        "--pytest-arg=5",
        "--pytest-arg=--group=2",
        "--pytest-arg=--splitting-algorithm",
        "--pytest-arg=least_duration",
        "--pytest-arg=--junit-xml",
        "--pytest-arg=report.xml",
        "--pytest-arg=--tb=line",
        "--pytest-arg=--no-header",
    )
    assert scheduled == configured


@pytest.mark.parametrize(
    "flag",
    (
        "-kslow",
        "-k",
        "-qx",
        "--lf",
        "--ff",
        "--sw",
        "--stepwise",
        "-x",
        "--maxfail=2",
        "--collect-only",
        "--pdb",
        "tests/test_scratch.py::test_scratch",
    ),
)
def test_pytest_partial_modes_cannot_issue_keys(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    plan = cached(make_repo(SOURCES), capsys, "plan", f"--pytest-arg={flag}")
    assert plan["decision"] == "FULL"
    assert plan["keys"] == {}
    assert {"code": "unsupported-runner-args", "path": ".", "scope": "."} in plan["reasons"]


def test_only_a_pass_is_recorded_and_a_recorded_pass_skips_until_something_changes(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    plan = tmp_path / "plan.json"
    initial = cached(root, capsys, "plan")
    plan.write_text(json.dumps(initial), encoding="utf-8")
    failed = "pkg/tests/test_resource.py"
    report = junit(
        tmp_path / "junit.xml", [test for test in initial["run"] if test != failed], failed=[failed]
    )
    receipt = tmp_path / "receipt.json"
    rejected = cached(
        root,
        capsys,
        "record",
        "--plan",
        str(plan),
        *receipt_for_plan(receipt, plan, report, exit_code=1),
    )
    assert rejected["tests"] == []
    assert cached(root, capsys, "plan")["skippable"] == []
    report = junit(report, initial["run"])
    recorded = cached(
        root, capsys, "record", "--plan", str(plan), *receipt_for_plan(receipt, plan, report)
    )
    assert recorded["tests"] == sorted(initial["keys"])
    second = cached(root, capsys, "plan")
    assert second["skippable"] == sorted(initial["keys"])
    assert "pkg/tests/test_calc.py" not in second["run"]
    (root / "pkg/calc.py").write_text("def double(x: int) -> int:\n    return x + x\n", "utf-8")
    third = cached(root, capsys, "plan")
    assert third["skippable"] == ["tests/test_scratch.py"]


def test_a_skippable_test_that_failed_is_reported_and_strict_fails_the_run(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    tests = tmp_path / "tests.txt"
    test = "pkg/tests/test_calc.py"
    tests.write_text(test + "\n", encoding="utf-8")
    first = tmp_path / "plan.json"
    first.write_text(
        json.dumps(cached(root, capsys, "plan", "--tests-file", str(tests))), encoding="utf-8"
    )
    ok = junit(tmp_path / "ok.xml", [test])
    receipt = tmp_path / "receipt.json"
    cached(root, capsys, "record", "--plan", str(first), *receipt_for_plan(receipt, first, ok))
    again = tmp_path / "again.json"
    shadow = cached(root, capsys, "plan", "--tests-file", str(tests))
    again.write_text(json.dumps(shadow), encoding="utf-8")
    bad = junit(tmp_path / "bad.xml", [t for t in shadow["collected"] if t != test], failed=[test])
    evidence = receipt_for_plan(receipt, again, bad, mode="shadow", exit_code=1)
    report = cached(root, capsys, "report", "--plan", str(again), *evidence)
    assert report["would_skip_failed"] == [test]
    args = ["--repo", str(root), "test-cache", "report", "--plan", str(again)]
    assert main([*args, *evidence, "--strict"]) == 1
    capsys.readouterr()
    durations = tmp_path / "durations.json"
    durations.write_text(json.dumps({test: 4.5}), encoding="utf-8")
    good = junit(tmp_path / "good.xml", shadow["collected"])
    saved = cached(
        root,
        capsys,
        "report",
        "--plan",
        str(again),
        *receipt_for_plan(receipt, again, good, mode="shadow"),
        "--durations",
        str(durations),
    )
    assert saved["would_skip_passed"] == 1
    assert saved["saved_seconds"] == 4.5


def test_passes_travel_between_checkouts_as_lines_and_expire(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    plan = tmp_path / "plan.json"
    test = "pkg/tests/test_calc.py"
    tests = tmp_path / "tests.txt"
    tests.write_text(test + "\n", encoding="utf-8")
    plan.write_text(
        json.dumps(cached(root, capsys, "plan", "--tests-file", str(tests))), encoding="utf-8"
    )
    ok = junit(tmp_path / "ok.xml", [test])
    cached(
        root,
        capsys,
        "record",
        "--plan",
        str(plan),
        *receipt_for_plan(tmp_path / "receipt.json", plan, ok),
    )
    assert main(["--repo", str(root), "test-cache", "export"]) == 0
    exported = capsys.readouterr().out
    assert len(exported.splitlines()) == 1
    lines = tmp_path / "passes.jsonl"
    lines.write_text(exported, encoding="utf-8")
    other = tmp_path / "clone"
    commit(root)
    git(tmp_path, "clone", "-q", str(root), str(other))
    assert cached(other, capsys, "plan")["skippable"] == []
    assert cached(other, capsys, "import", str(lines))["imported"] == 1
    assert cached(other, capsys, "plan")["skippable"] == ["pkg/tests/test_calc.py"]
    assert cached(other, capsys, "plan", "--ttl-days", "-1")["skippable"] == []
    assert cached(other, capsys, "prune", "--ttl-days", "-1")["pruned"] == 1
    assert cached(other, capsys, "plan")["skippable"] == []


def test_a_host_supplies_the_closures_its_own_selection_knows(
    make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    closures = tmp_path / "closures.json"
    closures.write_text(
        json.dumps(
            {
                "pkg/tests/test_calc.py": {"files": ["pkg/calc.py"], "unbounded": None},
                "tests/test_scratch.py": {"unbounded": "tree-scan"},
            }
        ),
        encoding="utf-8",
    )
    narrow = cached(root, capsys, "plan", "--closures-file", str(closures))
    assert isinstance(narrow["keys"], dict)
    assert list(narrow["keys"]) == ["pkg/tests/test_calc.py", "pkg/tests/test_resource.py"]
    assert narrow["unbounded"] == {
        "tests/test_repo_read.py": "unanchored-read:tests/test_repo_read.py",
        "tests/test_scratch.py": "tree-scan",
    }
    (root / "README.md").write_text("# changed\n", encoding="utf-8")
    moved = cached(root, capsys, "plan", "--closures-file", str(closures))
    assert isinstance(moved["keys"], dict)
    assert moved["keys"]["pkg/tests/test_calc.py"] == narrow["keys"]["pkg/tests/test_calc.py"]
    assert "tests/test_scratch.py" not in moved["keys"]
    assert isinstance(narrow["uncacheable"], dict)
    assert narrow["uncacheable"]["tests/test_scratch.py"] == "tree-scan"


def test_a_test_in_the_native_lane_is_never_cached(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    plan = cached(root, capsys, "plan")
    assert "tests/test_db.py" not in plan["keys"]  # type: ignore[operator]
    native = cached(root, capsys, "plan", "--lane", "native")
    assert native["uncacheable"] == {"tests/test_db.py": "native-lane:fixture:db_url"}


@pytest.mark.parametrize("lane", ("static", "native"))
def test_lane_inventory_accepts_exact_lane_or_full_collection(
    lane: str, make_repo: RepoFactory, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(SOURCES)
    full = cached(root, capsys, "plan", "--lane", lane)
    assert full["decision"] == "SELECTED"
    assert "inventory" not in full
    assert set(full["affected"]) < set(full["collected"])

    def plan_with(files: list[str]) -> dict:
        evidence = plan_evidence(tmp_path, "pytest", ".", "pyproject.toml", files, ["uv.lock"])
        assert main(["--repo", str(root), "test-cache", "plan", "--lane", lane, *evidence]) == 0
        return json.loads(capsys.readouterr().out)

    lane_plan = plan_with(full["affected"])
    assert lane_plan["decision"] == "SELECTED"
    assert lane_plan["inventory"] == full["affected"]
    assert lane_plan["keys"] == full["keys"]
    assert lane_plan["collected"] == full["collected"]
    rejected = plan_with(full["affected"][:-1])
    assert rejected["decision"] == "FULL"
    assert rejected["keys"] == {}
    assert {"code": "inventory-mismatch", "path": ".", "scope": "."} in rejected["reasons"]


def test_host_environment_uses_os_name_without_kernel_release() -> None:
    env = host_environment([])
    assert env["platform"] == platform.system()
    assert env["machine"] == platform.machine()
    release = platform.release()
    if release:
        assert release not in env["platform"]
    if platform.platform() != platform.system():
        assert env["platform"] != platform.platform()


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ("import os\nos.getcwdb()\n", "current-working-directory"),
        ("from pathlib import WindowsPath as P\nP.cwd()\n", "current-working-directory"),
        ("from os import path as p\np.abspath('cfg')\n", "current-working-directory"),
        ("import os\nos.listdir()\n", "current-working-directory"),
        ("import os\nos.scandir(path=None)\n", "current-working-directory"),
        ("from io import open as read\nread(file='cfg')\n", "relative-path"),
        ("import os\nos.stat(path='cfg')\n", "relative-path"),
        ("import os\nos.open('cfg', 0, dir_fd=None)\n", "relative-path"),
        ("import os\nos.open('cfg', 0, dir_fd=directory)\n", None),
        ("import os\nos.path.realpath('cfg')\n", "relative-path"),
        ("import glob\nglob.iglob('cfg/*')\n", "relative-path"),
        ("import glob\nglob.glob('*.cfg', root_dir=directory)\n", None),
        ("import shutil\nshutil.copy(src='/tmp/a', dst='cfg')\n", "relative-path"),
        ("import shutil\nshutil.copy(dst='/tmp/a', src='cfg')\n", "relative-path"),
        ("from sqlite3 import connect as db\ndb(database='cfg.sqlite')\n", "relative-path"),
        ("import sqlite3\nsqlite3.connect(':memory:')\n", None),
        ("import sqlite3\nsqlite3.connect('file::memory:?cache=shared', uri=True)\n", None),
        ("import sqlite3\nsqlite3.connect('file:/tmp/test.sqlite', uri=True)\n", None),
        ("conn.enable_load_extension(True)\n", "sqlite-load-extension"),
        ("conn.executescript('SELECT 1; AtTaCh DATABASE \"extra\" AS db')\n", "sqlite-attach"),
        ("conn.execute('SELECT attached, attachment FROM db')\n", None),
        ("from pathlib import PosixPath as P\nP(f'cfg/{name}').exists()\n", "relative-path"),
        ("from pathlib import Path\ndef probe():\n    file = Path('cfg')\n    file.exists()\n", "relative-path"),
        ("from pathlib import Path\nPath('cfg').name\n", None),
        ("from pathlib import Path\n(base / Path('cfg')).read_text()\n", None),
        ("from pathlib import Path\npath.symlink_to(Path('cfg'))\n", None),
        ("from pathlib import Path\nPath(f'/proc/{pid}/stat').read_text()\n", None),
        ("from pathlib import Path\nPath('/proc/self/cwd/cfg').read_text()\n", "proc-working-directory"),
        ("open('/proc/thread-self/cwd/cfg')\n", "proc-working-directory"),
        ("from pathlib import Path\n(Path(__file__).parent / name).is_file()\n", "unresolved-file-anchor"),
        ("from pathlib import Path\n(Path(__file__).parent / '../cfg').read_bytes()\n", "unresolved-file-anchor"),
        ("from pathlib import Path\nPath(__file__).with_name(variable).read_text()\n", "unresolved-file-anchor"),
        ("import os\ndef load(path):\n    path.read_text()\n    os.open(path, 0)\n", None),
    ],
)  # fmt: skip
def test_path_origin_reasons_are_visible_in_the_plan(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], source: str, reason: str | None
) -> None:
    test = "tests/test_origin.py"
    root = make_repo({**SOURCES, test: source})
    plan = cached(root, capsys, "plan", "--lane", "static")
    reasons = plan["unbounded"]
    sites = plan["unanchored_sites"]
    assert isinstance(reasons, dict) and isinstance(sites, dict)
    if reason is None:
        assert test not in reasons
        assert test not in sites
    else:
        assert reasons[test] == f"unanchored-read:{test}"
        assert sites[test] == [[len(source.splitlines()), reason]]


def test_inline_file_anchors_hash_their_target_and_track_a_previously_absent_file(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    source = (
        "from pathlib import Path\n"
        "import glob\n"
        "def test_probe():\n"
        "    assert Path(__file__).read_bytes()\n"
        "    assert (Path(__file__).resolve().parent.parent.parent / 'fixtures/a.csv').stat()\n"
        "    assert (Path(__file__).parents[2] / 'fixtures/absent.cfg').exists()\n"
        "    assert (Path(__file__).parents[2] / 'fixtures/nested').glob('*.txt')\n"
        "    assert glob.glob(str(Path(__file__).parents[2] / 'fixtures/stdlib/*.txt'))\n"
        "    assert (Path(__file__).parents[2] / 'fixtures/template.cfg').with_name('sibling.cfg').exists()\n"
    )
    test = "pkg/tests/test_inline.py"
    root = make_repo(
        {
            **SOURCES,
            test: source,
            "fixtures/a.csv": "original\n",
            "fixtures/nested/input.txt": "original\n",
            "fixtures/stdlib/input.txt": "original\n",
            "fixtures/unrelated.txt": "original\n",
        }
    )
    first = cached(root, capsys, "plan")
    reasons = first["unbounded"]
    assert isinstance(reasons, dict) and test not in reasons
    (root / "fixtures/unrelated.txt").write_text("changed\n", encoding="utf-8")
    unaffected = cached(root, capsys, "plan")["keys"]
    first_keys = first["keys"]
    assert isinstance(unaffected, dict) and isinstance(first_keys, dict)
    assert unaffected[test] == first_keys[test]
    (root / "fixtures/a.csv").write_text("changed\n", encoding="utf-8")
    changed = cached(root, capsys, "plan")
    changed_keys = changed["keys"]
    assert isinstance(changed_keys, dict)
    assert changed_keys[test] != first_keys[test]
    (root / "fixtures/absent.cfg").write_text("new\n", encoding="utf-8")
    git(root, "add", "fixtures/absent.cfg")
    added = cached(root, capsys, "plan")
    keys = added["keys"]
    assert isinstance(keys, dict)
    assert keys[test] != changed_keys[test]
    (root / "fixtures/nested/input.txt").write_text("changed\n", encoding="utf-8")
    listed = cached(root, capsys, "plan")["keys"]
    assert isinstance(listed, dict) and listed[test] != keys[test]
    (root / "fixtures/stdlib/input.txt").write_text("changed\n", encoding="utf-8")
    globbed = cached(root, capsys, "plan")["keys"]
    assert isinstance(globbed, dict) and globbed[test] != listed[test]
    (root / "fixtures/sibling.cfg").write_text("new\n", encoding="utf-8")
    git(root, "add", "fixtures/sibling.cfg")
    sibling = cached(root, capsys, "plan")["keys"]
    assert isinstance(sibling, dict) and sibling[test] != globbed[test]


@pytest.mark.parametrize("mode", ["assume-clean", "unsafe"])
def test_external_effect_stubs_apply_to_direct_and_transitive_imports(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    root = make_repo(
        {
            **SOURCES,
            "meizel.policy.toml": (
                POLICY + f'unknown-external = "{mode}"\n'
                "[test-cache.external-effects]\n"
                'vendor = "clean"\n'
                '"vendor.unsafe_member" = "unsafe"\n'
                '"second_vendor.clean_member" = "clean"\n'
                'other_vendor = "unsafe"\n'
            ),
            "pkg/middle.py": "from vendor import unsafe_member\n",
            "tests/test_transitive.py": "from pkg import middle\n",
            "tests/test_module.py": "import vendor\n",
            "tests/test_qualified.py": "import vendor as v\nv.unsafe_member()\n",
            "tests/test_symbol.py": "from second_vendor import clean_member\n",
            "tests/test_wildcard.py": "from vendor import *\n",
            "tests/test_explicit.py": "import other_vendor\n",
            "tests/test_unknown.py": "import unknown_vendor\n",
            "tests/test_stdlib.py": "import json\nfrom pathlib import Path\n",
        }
    )
    plan = cached(root, capsys, "plan", "--lane", "static")
    reasons = plan["unbounded"]
    assert isinstance(reasons, dict)
    assert reasons["tests/test_transitive.py"] == "external-unsafe:pkg/middle.py:vendor"
    assert reasons["tests/test_qualified.py"] == "external-unsafe:tests/test_qualified.py:vendor"
    assert reasons["tests/test_wildcard.py"] == "external-unsafe:tests/test_wildcard.py:vendor"
    assert (
        reasons["tests/test_explicit.py"] == "external-unsafe:tests/test_explicit.py:other_vendor"
    )
    if mode == "unsafe":
        assert (
            reasons["tests/test_unknown.py"]
            == "external-unsafe:tests/test_unknown.py:unknown_vendor"
        )
    else:
        assert "tests/test_unknown.py" not in reasons
    assert not reasons.keys() & {
        "tests/test_module.py",
        "tests/test_symbol.py",
        "tests/test_stdlib.py",
    }


def test_external_effects_of_a_root_conftest_reach_every_test(
    make_repo: RepoFactory, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(
        {
            **SOURCES,
            "meizel.policy.toml": POLICY + 'unknown-external = "unsafe"\n',
            "conftest.py": "from pkg import plugin\n",
            "pkg/plugin.py": "import third_party_plugin\n",
        }
    )
    reasons = cached(root, capsys, "plan", "--lane", "static")["unbounded"]
    assert isinstance(reasons, dict)
    assert reasons["pkg/tests/test_calc.py"] == "external-unsafe:pkg/plugin.py:third_party_plugin"
    assert reasons["tests/test_scratch.py"] == "external-unsafe:pkg/plugin.py:third_party_plugin"
