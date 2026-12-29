# meizel/ — Locality Rules

## What is it

`meizel/` is the home of the repository's locality rules. It is tooling, not
application code: it depends on the standard library only and never imports an
application package. `scripts/` may import `meizel`; `meizel` never imports
`scripts`.

The checker's vocabulary of ambient kinds belongs to the repository's policy, not to the code. What
a repository alone can say is declared in its `meizel.policy.toml`: the kinds of state it keeps
itself (the keys of `[ambient]`), the functions that read the world for their caller
(`[ambient-readers.<kind>]`), and every exemption. The checker's own vocabulary is the standard
library's (`argv`, `environ`, `clock`, `home`, `cwd`, `platform`, `pid`, `random`), so a repository
with a cache or a queue declares it in its policy and a manifest may name it from then on
([ambient kinds](ambient-kinds.md)).

## Language frontends

Every language the checker reads is a frontend (`meizel/language/frontends.py`), and each is
optional. A frontend owns the files of its language and turns them into `FileScan` records: the
facts (edges, fixtures, loads), purity items, ambient acquisitions, patches and problems of each
file. Everything after that (manifests, the dependency graph, recorded debt, exemptions, budgets,
test selection) reads those records and never the language, which is why Python and TypeScript share
one `check`, one `debt record` and one `debt prune`. The built-in frontends are `python` (the
standard library's `ast`, in process, `meizel/language/python/`) and `typescript` (the TypeScript
compiler, in a Node child whose result is the same record as JSON, `meizel/language/typescript/`
and `meizel/language/scan_codec.py`). The two packages share only the record (`file_scan.py`) and the
`Frontend` shape (`frontend.py`); neither imports the other, and the checker reads a language only
through `meizel.language` and the doors of the two packages.

A repository chooses its languages in `meizel.policy.toml`:

```toml
[languages]
enabled = ["python"]
```

With the table absent every built-in frontend runs. A repository that enables only `python` never
starts Node and never reads a `.ts` file; a name no frontend answers to is refused with the list of
the ones that exist.

## Language-neutral rules (done)

Python and TypeScript are separate packages that share only the record (`file_scan.py`) and the
`Frontend` shape, and the checker kernel (`contracts/`, `graph/`) imports neither: the Python-specific
judgments that used to sit there were moved into `language/python/` in four steps, listed below with the
release that did each. A third frontend (Rust) is then a package of its own plus one entry in the
registry. What the kernel still holds are messages and conventions that name a language (for example the
`typing.cast` wording of a type-cast diagnostic, the pytest-shaped test graph and the lint helpers of
`lint_common`); none of them is a judgment about a language's code.

- Done (0.9.0): the ambient sources. `Frontend.sources(state, policy, universe)` returns the `Sources`
  a frontend spells (the Python one resolves the policy's reader names through module bindings and
  follows re-exports, in `language/python/readers.py`; the TypeScript one has none), and
  `Frontend.stale_readers` reports the listed readers that no longer exist. The checker merges the
  enabled frontends' answers in `language/sources.py`, and `tests/languages/test_kernel_door.py` lists
  the kernel files that still import a frontend package.
- Done (0.10.0): the Python rules and the Python fields of a record. `Frontend.rules(view)` returns
  the diagnostics a language judges over the run (Python: `TYPE_CHECKING` blocks, readings spent as
  entropy, impure pytest fixtures, in `language/python/rules.py` and `fixture_purity.py`);
  `Frontend.facts(view)` the facts it adds (fixture requests resolved to a `conftest.py` or plugin,
  `path_scopes.toml` mounts); `Frontend.companions` the files a `--changed` run reads besides the
  changed ones (ancestor `conftest.py` files, plugin modules); `Frontend.evidence` the lines `explain`
  adds. The `view` (`RunView`) carries the run's scans and the answers only the manifests give (the
  purity of a path, the files `ambient-read` governs, the debt a violation is recorded as). What only
  Python records of a file (`fixtures`, `imported`, `input_appends`, `entropy`, `type_checking`,
  `deps`) is a `PythonRecord` in `FileScan.extra`: the frontend defines its type and its JSON form
  (`language/python/record.py`), the codec carries it as an opaque object, and
  `tests/languages/test_kernel_door.py` pins that no `contracts/` or `graph/` module imports the
  Python package or reads `FileScan.extra`. A scan cached before 0.10.0 is read again.
  **Breaking for a host that reads a Python scan** (`meizel.api.scan_tree`): those six fields are no
  longer attributes of `FileScan`; the one a host used, `type_checking`, is `type_checking_lines(scan)`
  (0.10.1), which `type_checking_violations` takes as before.
  0.10.2: the JSON form of a fixture function in the scan cache carries every field of it (it kept
  five of twelve, and no helper), so a scan read back from the cache equals the scan that was stored;
  `language/tests/test_scan_roundtrip.py` states that for every field of `FileScan`, `PythonRecord`,
  `FixtureState` and `FixtureFunction`.
- Done (0.11.0): Python import resolution. `Universe` is the tracked files and directories and names no
  language (`files_ending(suffixes)`, and `memo` for what a language derives from it, which is not
  pickled into a worker process). Module resolution, the lexical import bindings, the metadata of
  independently packaged projects and the reverse import closure live in `language/python/resolve/`
  (`PythonModules`, built once per universe by `python_modules`), the judgments built on them in
  `language/python/judge/`. `Frontend` gains `candidates` (every tracked file of the language),
  `impacted`, `projects` and `world_reads` (the Python call-graph propagation of `debt propagation`).
  **Breaking for a host that reads a `Universe`**: `python_files`, `typescript_files`, `roots`,
  `standalone_projects`, `resolve_module`, `canonical_name`, `is_first_party_name`, `context`,
  `context_for_module` and `source_files` are no longer attributes of it, `python_reverse_closure`
  is no longer exported by `meizel` or `meizel.graph` (`meizel.api.python_reverse_closure_at` keeps its
  name and meaning), and the metadata of an independently packaged project is read when Python first
  needs a module, not when the repository is opened, so a command that reads no Python no longer
  stops on a project whose metadata is invalid. `meizel.api` names are otherwise unchanged.
- Done (0.11.1): the remaining language names in `graph/` and the kernel. A `Frontend` says its own door
  files, source suffixes, package init files, which underscore names are its protocol, how a run's coverage
  names it, what it reads of a repository (for the warning of a `[roots]` table no file it reads can use)
  and what it reads of a call by name (`item_reads`); the checker takes the union (`DOOR_FILES`,
  `SOURCE_EXTENSIONS`, `PACKAGE_INITS`, `is_private_module` in `meizel.language`). The tables of
  the standard library's reads (`ambient_surface`, `ambient_process_table`, `ambient_judgments`) and the
  calls a `filesystem` or `sleep` root licenses are the Python frontend's (`language/python/surface/`);
  `graph/licensing.py` joins a `[roots]` declaration to a call by the line it was recorded on and by
  the language's `item_reads`. The licensing join used to ask the Python table for items of every
  language; a TypeScript item is keyed by its site (`scope#call`) and a site-keyed item licenses by
  line only, so no TypeScript item reached the table, and now none can. `tests/languages/test_kernel_door.py`
  has an empty list: `contracts/` and `graph/` import no frontend package, either language.
  **Breaking for a host that reads these**: `Universe.DOOR_FILES`, `SOURCE_EXTENSIONS` and
  `is_private_module` leave `meizel.graph.universe`; `meizel.graph` no longer exports the ambient
  tables, `FILESYSTEM_READS`, `SLEEP_CALLS` or `licensed`'s old signature; `Checkout.untracked_files`
  takes the suffixes to list; `ReachabilityScope` takes `source_suffixes` and `package_inits`;
  `Analysis` carries the `policy` it read. `meizel.api` names are unchanged.

Each step is accepted by running the whole repository before and after and comparing everything the
run reports (the check output, recorded debt, the test lanes, every file's `FileScan`, every fact and
diagnostic), byte for byte.

## Top-level packages and their roles

The root `meizel.toml` declares which top-level directories exist and what each is,
once. `[roles]` maps role names to directories. Repositories can add their own
labels for production code alongside built-in roles such as `standalone`,
`examples` and `tests`. Every visible top-level directory with Python or TypeScript
source must be listed under exactly one role, and every listed directory must exist; the manifest parser enforces both, and `[roles]` is accepted in the root manifest
only. The read and the decision are separate modules: `meizel.checkout` reads the table
(`read_roles(repo)`, `roles_at(root)`) once per process, at the entry that knows the
repository, and passes the parsed role -> directories mapping down as a value; `meizel.roles`
decides over that mapping without touching a file (`parse_roles(text, label=)`,
`select_packages(declared, *roles)`, `all_packages(declared)`, `check_table(table)`,
`pytest_test_hosts(declared)`). The lists that other files must keep as text (the pytest
`testpaths`, the pyright `include`, the wheel packages, the coverage source and the
package alternations of the pre-commit `files` patterns) sit in marked regions that
`python -m meizel roles write` regenerates. `meizel check`, including `check --changed`,
checks all those regions and other Python or TOML literals that list every package of
a role of three or more. These global `manifest-roles` diagnostics cannot be recorded
as debt. `roles check` remains a focused command using the same rule owner; it has no
separate hook. A new package is declared in one place or the check says where.

`standalone` holds independently installed production Python. Its
[project ownership, imports and independent checks](standalone.md)
keep production governance separate from the root distribution environment.

## Contents

- `graph/`, `language/` and `contracts/` are the checker, documented in
  [the checker node](checker/checker.md): `graph/` holds the model,
  the universe of tracked files, graph algorithms, and `universe.py` the two handles a decision layer reads a checkout
  with — the `Checkout` protocol and the `SourceTree` its `tree` property
  returns, a frozen dataclass whose reads are function fields, so a module that
  only decides takes one and reads nothing itself; `language/` the frontends
  that read a file into a `FileScan` (see [language frontends](#language-frontends)): `python/` holds
  the restricted Python forms, pytest fixture requests, mechanical purity and
  container-budget checks (`purity.py`, `purity_structure.py`) and the file scanner that composes
  them with import access, `typescript/` the adapter to the TypeScript compiler; `contracts/` the
  `meizel.toml` manifests, the rule, analysis, recorded debt, the policy file and the commands
  (`python -m meizel`). The layers form a DAG: `contracts` -> `language` -> `graph`.

- `lint_common.py` — the shared scan vocabulary of the standalone lints: test-path
  detection, scan-root resolution and the `--only` changed-files mode, over the
  `SourceTree` its caller built. Changed-files runs widen to a full scan when
  the lockfile that pins the checker changes, because that changes the verdict of untouched files.
- `budgets/` — the 1000-line file ceiling and the 20-entry directory cap: every
  judgment is in `budget_plans.py` (both ceilings, which directory entries are
  candidates, what counts as a Python file, which of a target and a structure
  directory is judged, which directories a target selects with their entry counts,
  what counts as a line, and the wording and order of hard violations), while
  `limits.py` walks and reads the checkout and `directory_budget.py` lists a
  directory and tests a judged path's links. A host's structure gate drives them. Near-cap reporting shares `check`'s changed-only, ten-percent
  headroom summary; it does not add a failure condition.
- `test_graph/` — test selection: the tests a change can affect, from the import graph and the
  scanned test facts (`meizel impacted`, `meizel tests`), and the test result cache built on it
  ([below](#test-result-cache)).

Rules a repository runs from its own gates, rather than through `meizel check`, belong to that
repository. They use this package as a library and keep their exemptions in the same policy file,
declared under `[sections]` ([the policy file](checker/policy/policy.md)).

## Test selection and result cache

The supported Python dependency toolchain is uv. A Python project is discovered
from `pyproject.toml`, and `uv.lock` provides the dependency pins. A
`pytest.ini` configures pytest within a project or at the repository root.
For TypeScript and JavaScript, pnpm uses `package.json` for packages,
`pnpm-workspace.yaml` for workspace membership, and `pnpm-lock.yaml` for pins.

Use `meizel tests --lang typescript --changed ... --json` to select Vitest and
Playwright files. Python remains the default. `--lang all` selects both
languages, and `--lane` filters the result. Supply both names of a rename and a
comparison ref when an old import or contract can still identify a consumer.
Runtime contract edges connect declared input file contents to consumers.
Declare each input that a separately launched producer reads. An explicit
input directory covers the bytes of its files.

An incomplete scan is attributed to the owning package. Impact queries can
fall back to that scope and its consumers while preserving independent
packages. A cache plan also checks the actual inputs of its selected runner
profile, including imported code and declared runtime contracts. A dynamic
TypeScript import makes its consumers unbounded within its package and
workspace dependency inputs. Other tests keep their individually proven inputs.

Configuration inputs are analyzed statically. A validated runner config and
its imported configuration files invalidate its tests when edited. Test-body
effects follow executable inputs such as test helpers and setup files.
Shared sources can resolve aliases and public assets in the context of each
consuming project or runner. Playwright discovery reads the project and
lifecycle paths while the runner evaluates its runtime options.

A v2 cache plan describes one pytest or Vitest invocation. A runner's collected
file inventory is the authority on membership. Run collection with the same
package, config, profile, arguments and environment as execution. Supply the
repository-relative file list in sorted order. With `--lane static` or
`--lane native`, the inventory may contain the entire collection or exactly
the files in that lane. Keep plans, reports and receipts outside the input
snapshot. Plan and run against the same snapshot.

The two host inputs to `test-cache plan` are JSON objects. Both use
`schema = "v2"` and identify the `runner`, `package` (use `"."` for the repository
root), `config` (a repository-relative path or null) and `profile`. Inventory adds
`files`. Execution adds the actual `runtime` version map
(`python` and `pytest`, or `node`, `vitest` and `vite`), `platform`,
`architecture`, a frozen `dependency_identity`, and the sorted `lockfiles`.
Proof of file isolation and deterministic execution is supplied by
`isolated` and `deterministic`. Provide the declared `environment` values as
strings or null for unset. Environment values participate in the hash.
Vitest versions 4 and 5 are supported. Pytest scheduling and reporting
arguments are ignored when forming keys. Behavioral arguments, including
plugin arguments, participate in the key in their original order. The planner
rejects partial-run options such as `-k`, `--last-failed` and individual case IDs.
Vitest built-in reporter and output-file arguments are also ignored when forming
keys. A custom reporter executes code, so it prevents reuse.

Plans without complete evidence still list known candidates and give reasons.
`FULL` calls for the original runner invocation. `SELECTED` lists
`run` and `skippable`; an empty `run` means the host can omit the selected
invocation. `SKIP` represents a proven empty invocation. A file key includes
the normalized invocation and the digest of the files it consumes. A host can
add inputs with `--closures-file`; graph inputs remain part of the result.

For shadow validation, run the complete inventory and use `test-cache report
--strict`. For recording, supply the original plan and the run's JUnit or
Vitest JSON report. A v2 receipt carries `plan_id`, `snapshot`,
`invocation`, a non-empty `nonce`, `read_only`, `mode` (`active` or
`shadow`), the repository-relative `attempted` file list, the actual runner
`exit_code`, and `reports` containing the SHA-256 digests of the raw report
files in argument order. Set `completed_day` to the UTC calendar date
(`YYYY-MM-DD`) when the runner completed. A missing, invalid, or future
completion date invalidates the receipt. Use `run` from the plan as the
expected inventory for active `SELECTED` runs. Cache hits may be absent from
these reports. For shadow runs and `FULL` fallbacks, expect the plan's
`inventory` when present and `collected` otherwise. Shadow verification audits
each proposed skip by running the test again.

Use `read_only: true` for a read-only checkout. For a writable checkout, set
`read_only: false`, provide matching `snapshot_before` and `snapshot_after`
captured at the runner boundaries, and attest `dirty_after: false`. Both
snapshots must match the plan snapshot. The host is responsible for the
accuracy of the receipt and for keeping test inputs stable during execution.

Enable `addFileAttribute` for Vitest JUnit. For Vitest JSON with paths from
another checkout, pass that runner's absolute repository root as
`report_root` in the receipt. For pytest-split, supply every shard's JUnit
report and a receipt covering the combined run and its actual exit status.
An incomplete report, a global runner error or a nonzero exit invalidates the
batch. Each reusable file has at least one passing case and all its reported
cases pass. A test file with a skip, pending task or no passing case earns
no pass. Other fully passing files in a valid batch can still be recorded.

### CI evidence commands

- `test-cache execution` writes the v2 execution document when given the
  runner, package, profile, runtime versions as repeated `--runtime NAME=VERSION`,
  and explicit `--isolated --deterministic` attestations. Pass each applicable
  lockfile using a repository-relative `--lockfile`. The command hashes those
  files and captures the platform, architecture and policy-declared environment.
  Supply `--config` relative to the runner package if it uses a config file.
- Use the same runner, package, config selection, execution document and
  behavior arguments with `plan`, `snapshot`, and `observe`. A config can be
  supplied with `--config` relative to the package or via Vitest runner
  arguments. `snapshot` prints the snapshot, invocation and Git dirty flag
  without selecting or recording tests.
- `observe --junit FILE --evidence-out FILE -- COMMAND …` runs the command
  verbatim, optionally in `--cwd`. It streams output and returns the command's
  status. Use a fresh JUnit file or have the runner rewrite it. The sidecar
  records both checkout boundaries and the report's SHA-256. Keep report and
  evidence paths distinct and outside the input snapshot.
- `attest --plan PLAN --evidence SIDECAR --junit REPORT --nonce RUN --out RECEIPT`
  checks the pairs in argument order and writes a v2 receipt. Include all
  pytest shards. Use default shadow mode for a complete inventory and
  `--mode active` for the selected files. Pass selected test paths only to the
  child command after `observe --`. Keep `--runner-arg` identical to the plan's
  invocation. An active `SELECTED` plan with an empty run list needs no runner
  or report. Omit both evidence flags and supply the same `--execution`, plus
  any explicit `--config`, `--runner-arg` and `--env` used in the plan. The
  attestation checks the live checkout and invocation before issuing the empty
  receipt. `report` and `record` still verify the receipt and reports.
- `report --markdown-summary FILE` replaces the file with the current summary.
  Estimated testcase seconds use JUnit `time` values unless `--durations`
  provides a separate time map. The estimate sums testcase durations and does
  not model wall-clock savings under parallel execution.
- `plan --run-files-out FILE` writes the plan's `run` list, one repository-relative
  path per line. Use that list for a `SELECTED` plan. An empty selected list or
  `SKIP` needs no test invocation. `FULL` still requires the original command.

Artifact paths and explicit `--cwd` are relative to the CLI working directory
or to the directory named by `--repo`. Without `--cwd`, the child inherits the
invoking process's working directory. Configure isolation and dependency
installation in CI.

Native tests and tests with a configured uncacheable marker keep running.
Opaque inputs appear in `unbounded`; `unanchored_sites` identifies the Python
path reads that could not be anchored. `[test-cache.external-effects]` gives a
third-party module or dotted member an effect of `"clean"` or `"unsafe"`.
Unsafe imports flow through project modules and pytest setup to their consumers.
Set `unknown-external = "unsafe"` to require declarations for otherwise unknown
Python imports. The default is `"assume-clean"`.

Passes expire after `--ttl-days` (14 by default), measured from the run's
`completed_day`. Recording the same receipt again preserves its expiry.
`export` and `import` exchange JSON lines. `prune` clears expired entries from
the SQLite store. Older pass
imports remain in their original namespace.

## Type-only guards

The `type-checking` code, the roles and policy it applies to, and how `diagnose` and the
standalone adapter report it: [the type-only guards
node](type-checking.md).
