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

## Test result cache

`meizel test-cache` lets a run skip a test file whose result was recorded as a pass and whose inputs
have not changed, the way Bazel reuses a test result. It plans and records; skipping is the caller's
choice, so a repository can run it in shadow first: plan, run everything, then `report` how the plan
would have fared.

- **The unit** is a test file, as in test selection and `--dist=loadfile`.
- **The key** is the hash of the test's path, lane and normalized pytest arguments (the options that
  only spread or print a run are dropped), the interpreter, platform and the environment variables the
  policy declares, the meizel version, and the content digest of every file in the test's *closure*.
- **The closure** is the inverse of test selection: a file is in it exactly when changing that file
  alone selects the test, so the cache never reuses a result where selection would run the test. A
  host whose selection knows more passes its own closures (`plan --closures-file`, a JSON object of
  `{test: {"files": [...]}}`, or `{test: {"unbounded": reason}}` for a test keyed by the whole tree).
- **Inputs the graph cannot bound** make the closure the whole tree. The path scan records visible
  origins such as the working directory, relative paths used by file operations, unresolved
  `__file__` paths and SQLite extension loading or `ATTACH`. A helper that consumes a path parameter
  takes its input from the caller. Projects must model path-producing callers and opaque operations
  for the dependency graph to give a sound closure. A statically resolved `__file__` operand adds a
  resource edge when the operand is used by a read or filesystem probe. Inline anchors can also
  select a sibling with a literal filename.
- **External effects** live in `[test-cache.external-effects]`. A named module or its most specific
  dotted member can be `"clean"` or `"unsafe"`. An unsafe import downgrades its consumers to whole-tree
  keys, including consumers of project modules or pytest setup that import it.
  `unknown-external = "unsafe"` applies this treatment to undeclared third-party imports as well.
  The startup default, `"assume-clean"`, leaves undeclared third-party inputs to the project.
  A module import includes initialization and is judged at the module name. A named `from` import is
  judged at the imported name, and qualified uses can add member effects.
- **Diagnostics** appear in the plan. `unbounded` keeps the reason per test, and
  `unanchored_sites` lists the source lines and reasons for the path-origin files it cites.
- **Never cached**: a test in the native lane, a test with a marker named by `[test-cache]
  uncacheable-markers` (`flaky` always), and any result that was not a pass. A recorded pass expires
  after `--ttl-days` (14), so every file runs again at least that often.
- **Not covered** by a key: environment variables the policy does not declare, the clock, randomness,
  the network, and state shared between test files. A test that depends on one is not a cache
  candidate; list its marker under `uncacheable-markers` or its variable under `env`.
- **Storage** is the scan cache's sqlite file in the git directory; `export` and `import` move the
  passes as JSON lines (a CI cache is one such file), `prune` deletes the expired.

```toml
[test-cache]
env = ["TZ"]
uncacheable-markers = ["network"]
unknown-external = "unsafe"

[test-cache.external-effects]
"vendor_parser" = "clean"
"vendor_parser.load_from_environment" = "unsafe"
```

## Type-only guards

The `type-checking` code, the roles and policy it applies to, and how `diagnose` and the
standalone adapter report it: [the type-only guards
node](type-checking.md).
