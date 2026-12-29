# `meizel-rs`: Full CLI Rust Engine

`meizel-rs` is a parallel Rust implementation of all 14 `meizel` CLI subcommands (`check`, `explain`, `impacted`, `tests`, `sync`, `test-cache`, `bootstrap`, `comments`, `debt`, `policy`, `budgets`, `facts`, `roles`, `reachability`), built on:

- `ruff_python_parser` / `ruff_python_ast` for Python parsing and token scanning
- `oxc_parser` / `oxc_semantic` / `oxc_resolver` for TypeScript/TSX/JS parsing and resolution (no Node.js runtime needed)
- `rayon` for parallel scanning and evaluation
- `rusqlite` (bundled) + `quick-xml` for `<git-common-dir>/meizel-scan-cache-v1.sqlite3` test-result cache interop with Python `meizel`

## CLI Dispatch & Environment Variables

`meizel/entry.py` dispatches all 14 subcommands to `meizel-rs` when available:

- `MEIZEL_ENGINE=auto` (default): use `meizel-rs` when found, otherwise fall back to Python.
- `MEIZEL_ENGINE=rust`: require `meizel-rs` (exit `2` if missing).
- `MEIZEL_ENGINE=python`: force the pure-Python implementation.
- `MEIZEL_RS_BIN`: explicit path to a `meizel-rs` binary.
- `MEIZEL_TODAY`: ISO date override (`YYYY-MM-DD`, UTC) passed through from `meizel/entry.py` for deterministic `debt` and `test-cache` TTL checks.
- `MEIZEL_HOST_ENV_JSON` / `MEIZEL_SCANNER_DIGEST`: passed through for `test-cache` so SQLite cache keys stay 100% interoperable between Python and Rust runs.
- `--no-cache` (global CLI flag): disables persistent scan caches for the invocation (both the Rust stat-verified cache and SQLite test-lane cache).

## Persistent Scan Cache

`meizel-rs` maintains a fail-safe, stat-verified persistent cache isolated per worktree under `<git-dir>/meizel-rs-cache-v1/` (so concurrent `git worktree` checkouts never overwrite one another, and `git worktree remove` cleans up automatically):

- `check.json`: full-repository `check` result and `.cache/meizel/budgets.md` snapshot.
- `lanes.json`: derived static/native test lanes (`tests --lane static|native --json`).
- `facts-out.json`: pre-rendered `facts --lang python --json` output for whole-repo queries.
- `scans-v2/`: 16-shard compact binary cache (`index.bin` + `00.bin`..`0f.bin`, string-interned via `compact_bin.rs`) storing per-file Python (`FileScan` + cross-file `module_bindings` dependency list) and TypeScript (`FileScan` + exported `enum` names) entries reused for incremental `check` and `facts` runs whenever `check.json` misses.

Every cache entry is keyed by schema version, executable `(size, mtime, ctime, ino)`, and content hashes: `check.json`, `lanes.json`, and `facts-out.json` check Git metadata (`index`, `HEAD`, `info/exclude`), tracked directory timestamps, and tracked file timestamps with a 2-second racy-timestamp SHA-256 content-hash guard, while `scans-v2/` validates policy, manifest, layout (`pyproject.toml` / `tsconfig.json` / `package.json`), ambient-source, and per-file signatures (with the same 2-second racy-timestamp SHA-256 guard, Python cross-file `module_bindings` invalidation, and TypeScript cross-file `enum` invalidation). Only dirty shards are rewritten on incremental edits. Writes use atomic sibling temp-file renames so concurrent invocations cannot observe partial files; corrupted files, read-only directories, and non-git directories are gracefully ignored or rebuilt.

For `tests --lane` and `facts --include-untracked`, both engines also fall back cleanly to filesystem traversal when `--repo` points at a non-git directory (including one nested inside a parent git checkout). `facts --lang python --include-untracked` includes non-ignored untracked `.py` files (via `git ls-files --cached --others --exclude-standard` inside git, or filesystem traversal outside git), accepts explicit untracked target paths, and bypasses `facts-out.json` and `scans-v2/` so untracked additions and deletions are never stale.

## Build & Verify

```sh
cargo fmt --manifest-path rust/Cargo.toml --check
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml
cargo build --manifest-path rust/Cargo.toml --release
MEIZEL_ENGINE=rust uv run pytest -n auto
```

Notes:
- `meizel/tests/languages/test_frontends.py::test_the_same_repository_without_the_policy_does_need_node` and `::test_comment_cache_preserves_warning_policy_and_prune` explicitly pin `MEIZEL_ENGINE=python` because they test Node-availability and CPython `CommentCache` / `SyntaxWarning` contracts that do not apply to `ruff_python_parser` / `oxc_parser`.
- On repositories whose `pyproject.toml` lists a non-glob `testpaths` entry (such as `testpaths = ["meizel"]`), Python raises an uncaught `ValueError` (exit `1` traceback), whereas `meizel-rs` reports `meizel: unsupported pytest testpaths pattern: "..."` and exits `2`.

## Packaging & Distribution (`maturin` Binary Wheel)

`pyproject.toml` uses `maturin` with `bindings = "bin"` to package both the pure-Python `meizel` package (including `meizel.api` and the `MEIZEL_ENGINE=python` fallback) and the stripped `meizel-rs` binary in `<dist>.data/scripts/meizel-rs` with zero runtime Python dependencies (`dependencies = []`). The `meizel` command installed by the wheel launches the sibling `meizel-rs` binary. Use `python -m meizel` for engine selection.

### Binary Resolution Order (`meizel/entry.py`)

`meizel/entry.py::resolve_rust_binary()` resolves `meizel-rs` in priority order:

1. `MEIZEL_RS_BIN` explicit override (fails closed if set to a missing or non-executable path).
2. `Path(sysconfig.get_path("scripts")) / "meizel-rs"` (wheel install).
3. `Path(sys.executable).parent / "meizel-rs"` (venv / `uv` install fallback).
4. `shutil.which("meizel-rs")` (system `PATH`).
5. `<repo>/rust/target/release/meizel-rs` (in-tree development fallback).

`MEIZEL_ENGINE=python` always bypasses `meizel-rs` even when the binary is installed alongside Python in `.venv/bin/meizel-rs`.

### Local Wheel & Sdist Builds

```sh
MACOSX_DEPLOYMENT_TARGET=11.0 uvx --from 'maturin>=1.7,<2.0' maturin build --release --out dist --locked
uvx --from 'maturin>=1.7,<2.0' maturin sdist --out dist
```

On a source checkout without `cargo` installed, skip building the local project and run against the checkout directly:

```sh
uv sync --locked --no-install-project
PYTHONPATH=. MEIZEL_ENGINE=python uv run --no-sync python -m meizel check
```

### Multi-Platform Releases (`.github/workflows/release.yml`)

Pushing a tag `v<version>` matching `pyproject.toml` and `rust/Cargo.toml` triggers `.github/workflows/release.yml`, which builds, inspects, and smoke-tests (in a fresh `uv venv` with `cargo` stripped from `PATH`) wheels for:

- `aarch64-apple-darwin` (`macos-15`, `MACOSX_DEPLOYMENT_TARGET=11.0`): `meizel-<version>-py3-none-macosx_11_0_arm64.whl`
- `x86_64-unknown-linux-gnu` (`ubuntu-24.04`, `manylinux_2_28`): `meizel-<version>-py3-none-manylinux_2_28_x86_64.whl`
- `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`, `manylinux_2_28`): `meizel-<version>-py3-none-manylinux_2_28_aarch64.whl`

It also builds the source distribution (`meizel-<version>.tar.gz`), generates `SHA256SUMS.txt`, and publishes all assets to the GitHub Release. Manual `workflow_dispatch` runs perform the full build and smoke-test matrix as artifacts without creating a release.

### Downstream Consumption (Zero `cargo` Required)

Downstream projects managed by `uv` can pin the prebuilt GitHub Release wheels directly by platform marker (`uv lock` records SHA-256 digests in `uv.lock`; for `pip --require-hashes`, copy digests from `SHA256SUMS.txt`):

```toml
[dependency-groups]
dev = [
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.17.2/meizel-0.17.2-py3-none-macosx_11_0_arm64.whl ; sys_platform == 'darwin' and platform_machine == 'arm64'",
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.17.2/meizel-0.17.2-py3-none-manylinux_2_28_x86_64.whl ; sys_platform == 'linux' and platform_machine == 'x86_64'",
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.17.2/meizel-0.17.2-py3-none-manylinux_2_28_aarch64.whl ; sys_platform == 'linux' and platform_machine == 'aarch64'",
]
```

To build from source instead (requires `rustc`/`cargo` >= 1.95), keep using the git dependency:

```toml
[dependency-groups]
dev = ["meizel @ git+https://github.com/zhiyuan-zhang0206/meizel@v0.17.2"]
```

## De-Dual-Engine Deletion Checklist

Because `meizel/api.py` currently re-exports both CLI entry points and Python library helpers used by host repositories' custom lint/CI scripts, removing the duplicate Python engine splits cleanly into two steps:

### Phase 3a — Remove Duplicate CLI Orchestrators (after wheel packaging + CI cutover)
Once `meizel-rs` is shipped via wheels and CI runs exclusively with `meizel-rs`, delete the CLI-only orchestrators below (and keep `meizel/entry.py` as a thin launcher to `meizel-rs`):
- `meizel/contracts/cli.py`
- `meizel/contracts/bootstrap.py`
- `meizel/contracts/debt_carry.py`
- `meizel/contracts/debt_report.py`
- `meizel/contracts/debt_rules.py`
- `meizel/contracts/debt_sites.py`
- `meizel/contracts/debt_symbol.py`
- `meizel/contracts/explain.py`
- `meizel/contracts/test_cache.py`
- `meizel/budgets/check_report.py`
- `meizel/budgets/directory_budget.py`
- `meizel/budgets/snapshot.py`
- `meizel/frontend_install.py`
- `meizel/language/python/closure_at.py` (if no external `meizel.api` consumer remains)

### Phase 3b — Remove Python Rule Engine & Node TypeScript Bridge
Downstream host repositories still import library helpers from `meizel.api` (such as `allowances`, `lint_common`, `roles_at`, `select_packages`, `lanes_at`, `pytest_test_hosts`, `framework_dirs`, `tracked_children`, `source_tree`, `tracked_files`, `GitRepo`, `SourceTree`, `MeizelError`, `analyze`, `load_manifests`, `load_policy`, `prepare_policy_snapshot`, `scan_tree`, `type_checking_*`, `package_local_tests`, `propagate_test_consumers`, and `typescript_files`).
Before deleting the remaining Python engine and Node bridge:
1. Back `analyze`, `scan_tree`, `prepare_policy_snapshot`, and `test_graph` consumers via `meizel-rs` JSON output or PyO3 bindings (or decouple them from `meizel/language/typescript/compiler/`).
2. Decouple `meizel/language/typescript/files.py` from the rest of `meizel/language/typescript/` so `typescript_files` stays usable without Node.
3. Make `rust/src/tables_gen.rs` the primary maintained source of truth (remove the `export_rust_tables` freshness check from CI) and delete:
   - `toolchain/` (`package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml`)
   - `meizel/language/typescript/compiler/*.mjs` and `adapter.py`, `cache.py`, `comments.py`, `decode.py`, `forms.py`, `frontend.py`, `model.py`, `runtime.py`, `config.py`
   - `meizel/language/python/` rule/scanner/judge modules and `export_rust_tables.py`
   - `meizel/contracts/` modules no longer imported by `meizel.api`
   - `meizel/tests/languages/test_frontends.py::test_the_same_repository_without_the_policy_does_need_node` and `::test_comment_cache_preserves_warning_policy_and_prune`
   - Node/pnpm setup steps from `.github/workflows/ci.yml`
4. Consider adding a persistent scan cache in `meizel-rs` for `tests --lane static|native` (where Python's warm cache currently runs in ~370 ms vs Rust's stateless ~473 ms re-parse).

## Measured Benchmarks (4,683-file Python + TypeScript monorepo, with persistent scan cache)

Uncontended wall-clock timings on a 4,683-file repository (`meizel-rs` outputs verified byte-for-byte identical across cold, incremental, warm, `--no-cache`, and Python runs; `scans-v2/` compact string-interned cache is 4.57 MB total across 16 shards plus a 387-byte `index.bin`, down from 20.74 MB single-file JSON):

| Command | Python Cold | `meizel-rs` Cold | `meizel-rs` 1-File Inc | `meizel-rs` Warm | `meizel-rs` `--no-cache` | Warm vs Cold Speedup | Warm vs Python Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `check` | 8283.8 ms | 273.6 ms | **161.3 ms** (TS) / **162.1 ms** (Py, 5-file) | **10.2 ms** | 238.7 ms | 26.8x | 812.1x |
| `tests --lane static --json` | 3533.6 ms | 282.0 ms | — | **7.7 ms** | 238.8 ms | 36.5x | 458.9x |
| `tests --lane native --json` | 3495.4 ms | 283.5 ms | — | **8.7 ms** | 245.7 ms | 32.6x | 401.8x |
| `facts --lang python --json` | 4385.1 ms | 227.3 ms | — | **33.3 ms** | 169.8 ms | 6.8x | 131.7x |
| `budgets check --json` | 418.9 ms | 68.3 ms | — | **64.3 ms** | 63.5 ms | 1.1x | 6.5x |
| `policy show --json` | 81.5 ms | 4.1 ms | — | **3.4 ms** | 2.9 ms | 1.2x | 24.0x |

Note on incremental `check` headroom: AST parsing of all 3,250 source files in parallel accounts for only ~77 ms (`238.7 ms - 161.3 ms`), while 1-file and 5-file incremental runs sit flat at ~161–162 ms because whole-repo `py_texts` reads, `python_sources` token scanning, and single-threaded `judge_facts` / `purity_diagnostics` / `python_rules` / `ledger::reconcile` still run over the full graph. Parallelizing those post-scan stages and caching per-file text summaries are natural follow-ups if sub-100 ms incremental `check` is needed.
