# `meizel-rs`: Full CLI Rust Engine

`meizel-rs` is a parallel Rust implementation of all 12 `meizel` CLI subcommands (`check`, `explain`, `impacted`, `tests`, `sync`, `test-cache`, `bootstrap`, `comments`, `debt`, `policy`, `roles`, `reachability`), built on:

- `ruff_python_parser` / `ruff_python_ast` for Python parsing and token scanning
- `oxc_parser` / `oxc_semantic` / `oxc_resolver` for TypeScript/TSX/JS parsing and resolution (no Node.js runtime needed)
- `rayon` for parallel scanning and evaluation
- `rusqlite` (bundled) + `quick-xml` for `<git-common-dir>/meizel-scan-cache-v1.sqlite3` test-result cache interop with Python `meizel`

## CLI Dispatch & Environment Variables

`meizel/entry.py` dispatches all 12 subcommands to `meizel-rs` when available:

- `MEIZEL_ENGINE=auto` (default): use `meizel-rs` when found, otherwise fall back to Python.
- `MEIZEL_ENGINE=rust`: require `meizel-rs` (exit `2` if missing).
- `MEIZEL_ENGINE=python`: force the pure-Python implementation.
- `MEIZEL_RS_BIN`: explicit path to a `meizel-rs` binary.
- `MEIZEL_TODAY`: ISO date override (`YYYY-MM-DD`, UTC) passed through from `meizel/entry.py` for deterministic `debt` and `test-cache` TTL checks.
- `MEIZEL_HOST_ENV_JSON` / `MEIZEL_SCANNER_DIGEST`: passed through for `test-cache` so SQLite cache keys stay 100% interoperable between Python and Rust runs.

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

`pyproject.toml` uses `maturin` with `bindings = "bin"` to package both the pure-Python `meizel` package (including `meizel.api` and the `MEIZEL_ENGINE=python` fallback) and the stripped `meizel-rs` binary in `<dist>.data/scripts/meizel-rs` with zero runtime Python dependencies (`dependencies = []`).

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
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.14.0/meizel-0.14.0-py3-none-macosx_11_0_arm64.whl ; sys_platform == 'darwin' and platform_machine == 'arm64'",
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.14.0/meizel-0.14.0-py3-none-manylinux_2_28_x86_64.whl ; sys_platform == 'linux' and platform_machine == 'x86_64'",
    "meizel @ https://github.com/zhiyuan-zhang0206/meizel/releases/download/v0.14.0/meizel-0.14.0-py3-none-manylinux_2_28_aarch64.whl ; sys_platform == 'linux' and platform_machine == 'aarch64'",
]
```

To build from source instead (requires `rustc`/`cargo` >= 1.95), keep using the git dependency:

```toml
[dependency-groups]
dev = ["meizel @ git+https://github.com/zhiyuan-zhang0206/meizel@v0.14.0"]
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

## Measured Benchmarks (3,271-file Python + TypeScript monorepo, stateless Rust)

Uncontended wall-clock timings on a 3,271-file repository (2,840 Python + 431 TypeScript files):

| Command | Python Cold | Python Warm | `meizel-rs` | Cold Speedup | Warm Speedup |
| --- | ---: | ---: | ---: | ---: | ---: |
| `check` | 6479.7 ms | 1305.6 ms | 271.4 ms | 23.9x | 4.8x |
| `explain` | 5813.7 ms | 888.7 ms | 236.0 ms | 24.6x | 3.8x |
| `impacted` | 1219.6 ms | 363.0 ms | 75.7 ms | 16.1x | 4.8x |
| `tests --lane static` | 4626.8 ms | 379.0 ms | 472.9 ms | 9.8x | 0.8x |
| `tests --lane native` | 4547.1 ms | 365.3 ms | 473.7 ms | 9.6x | 0.8x |
| `tests --changed` | 4514.0 ms | 539.9 ms | 425.0 ms | 10.6x | 1.3x |
| `reachability` | 5784.0 ms | 854.7 ms | 237.8 ms | 24.3x | 3.6x |
| `roles check` | 437.4 ms | 353.0 ms | 49.4 ms | 8.9x | 7.1x |
| `comments corpus jsonl` | 2143.5 ms | 443.6 ms | 96.4 ms | 22.2x | 4.6x |
| `debt` | 141.3 ms | 138.0 ms | 26.6 ms | 5.3x | 5.2x |
| `debt approved` | 364.4 ms | 346.3 ms | 20.8 ms | 17.5x | 16.7x |
| `debt sites` | 5046.5 ms | 565.8 ms | 488.7 ms | 10.3x | 1.2x |
| `debt propagation` | 7781.7 ms | 2786.3 ms | 317.8 ms | 24.5x | 8.8x |
| `policy diff` | 129.4 ms | 126.9 ms | 26.5 ms | 4.9x | 4.8x |
| `policy surface` | 1057.2 ms | 1283.7 ms | 1057.0 ms | 1.0x | 1.2x |
