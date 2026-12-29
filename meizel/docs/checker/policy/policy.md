# meizel/ — The Policy File

## What is it

Some forms are legitimate only where a person decided they are: a file that loads
code at run time (`[loads]`), a file that runs code from outside the repository
(`[external]`), a file that owns an attribute name only the run knows (`[dynamic-attrs]`), and
default-argument injection. A manifest used to grant these by
itself, with a reason in free text. A reason in prose stops nothing, so the grant
moved out: `meizel.policy.toml` at the repository root is the one place that lists
every allowance, and the only hard-coded one.

```toml
[external]
"app/runner.py" = "executes the schedule script the user wrote"

[dynamic-attrs]
"app/proxy.py" = "forwards every attribute to the connection it builds on first use"

[loads]
"app/loader.py" = ["meiva_builtins"]

[default-arguments]
```

## Narrowing a language's scope

TypeScript checks use `[typescript].package-dir` as their default scope.
Explicit `scopes` can narrow the set. A directory that comes into scope needs
a manifest for its existing reads. Recorded debt can capture those reads as
the rules' coverage grows. See [TypeScript source selection](../typescript.md).

## Test runner isolation

Use `[test-graph].guarded-globals` to declare which browser network globals the
TypeScript unit test setup blocks for the entire execution. Each declaration is
a guarantee made by the repository. Keep real-I/O tests in paths explicitly
assigned to the native lane.

```toml
[test-graph]
guarded-globals = ["fetch", "XMLHttpRequest", "EventSource"]
native-paths = ["apps/web/tests/network/"]
```

The supported globals are `fetch`, `XMLHttpRequest`, `EventSource` and
`WebSocket`. Node network modules and clients still require the native lane.
Native path prefixes apply to test files in both languages at path boundaries.
Both lists default to empty.

## Rule tables

The same file holds the exemptions of the checker's rules, one top-level table per rule, so no
rule keeps a list of exceptions in its code. A table has sections of two shapes:
`name = "reason"` entries (a file, a site, an environment variable; the reason is required) and
lists of names (a vocabulary of callees). The checker's rules and their sections are the closed
list `RULES` in `meizel/allowances.py`, which is also the only reader: a typo in a table or
section name is `policy-syntax`, not an exemption that silently allows nothing.

| Table | Rule | Sections |
|---|---|---|
| `ambient` | the state kinds the repository keeps itself and the names through which each is reached (`meizel/contracts/ambient_read.py`, [ambient reads](../ambient.md)) | no fixed sections: each key declares one kind (a lowercase name that is not a standard-library kind) and lists its names (`name()` acquires only when called) |
| `ambient-readers.<kind>` | functions that read the world on their caller's behalf (`meizel/contracts/ambient_read.py`, [readers](../ambient-readers.md)) | one table per kind of `AmbientKind` and one per kind `[ambient]` declares: `pkg.module.name()` or `pkg.module.Class.method()`, or `pkg.module.NAME` for an object read at every use, and what it reads |
| `python-commands` | bare Python subprocess invocations | `argv-wrappers` (list) |
| `approved-patches` | test-support files that patch on purpose (`meizel/contracts/analysis.py`, [patching](../patching/patching.md)) | `files`; `max-files` (the list's budget: past it a run fails as `approved-budget`) |
| `purity` | mechanical purity rules (`strict` / `ratchet`) | `pure-third-party`, `impure-imports`, `impure-calls`, `impure-fixtures`, `max-uses`, `max-exports`, `max-public-symbols`, `max-params`, `max-attr-hops` (lists) |
| `public-surface` | module-level names, besides `__all__`, whose list value names what a module exports. The selection cutoff that read it was removed, so a repository declares no names; the table stays known so an earlier tree still parses | `names` (list) |
| `lint` | the code of the repository's own lints | `tooling` (list of path prefixes): a change under one widens every `--only` run of a lint built on `lint_common` to the full scan, as a change to the policy or `uv.lock` does |
| `test-graph` | what test selection knows about the repository's tests (`meizel/test_graph/`) | `native-fixtures`, `native-markers`, `native-modules` (a test that reaches one runs in the native lane); `native-paths`, `guarded-globals`; `pytester-native-tokens`; `tree-scan-pins` (tests that read the whole tree and always run); `global-files`, `global-prefixes` (a change runs every test); `frontend-prefixes` (a change outside Python runs none); `excluded-prefixes` (never scanned or selected); `doc-dirs`, `doc-excluded-roots`, `doc-excluded-names` (which Markdown is documentation only) — all lists |
| `test-cache` | what the test result cache (`meizel test-cache`, [docs](../../meizel.md#test-result-cache)) may reuse | `env` (variables whose values join a key), `uncacheable-markers` (tests holding one are never cached; `flaky` always is) — lists |
| `type-checking` | `if TYPE_CHECKING:` | `files` |
| `languages` | which language frontends a run uses (`meizel/language/frontends.py`, [language frontends](../../meizel.md#language-frontends)) | `enabled` (list of frontend names, `python` and `typescript`; absent means every built-in frontend; an unknown name is refused) |
| `typescript` | TypeScript/TSX scanning (`meizel/language/typescript/`) | `scopes`, `import-sources`, `aliases`, `extensions`, `impure-calls`, `impure-hooks`, `inlined-env-roots`, `package-dir`, `toolchain-dir` (lists) |

## Host rules

A repository's own rules, the ones its gates run and `meizel check` does not, keep their
exemptions in the same file. The `[sections]` table declares the shape of each of their tables,
section by section: `"names"` for a list, `"reasons"` for a `name = "reason"` table, and `"*"`
for a reasons table per name the rule governs:

```toml
[sections.clock-lattice]
family-modules = "names"
independent-clocks = "reasons"

[sections.single-owner]
"*" = "reasons"
```

A declared table is read by the same reader (`Policy.names`, `Policy.reasons`), and its entries are
part of `policy diff` and the removal record like the checker's own. An undeclared table, a section
the declaration does not name, or a declaration that takes a checker table is `policy-syntax`.

An entry that names a file or a site still goes stale when the file is gone or the site is no
longer reported; the lint fails and says which table to remove it from. A lint reads the file
when it is imported, and a change to the file widens a changed-files run to the full scan, so
removing an entry is judged against the whole repository.

## What is checked

- A manifest `[external]` or `[dynamic-attrs]` site, or a `[loads]` site with its directories, that the
  policy does not list is `unlisted-allowance`. The reason written in a manifest
  has no effect. Where the policy lists nothing, nothing is allowed.
- A malformed policy, an unknown table or section, or an entry of the wrong shape is
  `policy-syntax`, reported at the policy's own path.
- `[default-arguments]` is closed and empty: injecting a collaborator through a
  default parameter is not allowed. If it ever is, the allowed values are written
  in that table and checked by the tool.
- An entry the policy lists but no manifest uses is harmless; removing code never
  needs a policy edit.

## Changing it

Agents do not edit this file unless the task names the entry. `python -m meizel policy
diff --against <ref>` lists every entry added, removed or changed since the ref.

`python -m meizel policy surface --against <ref>` reports the same comparison, plus every manifest's
`[roots]` and `[state]`, as one markdown block for a check summary: each declaration by direction -
`narrower` where the checker stops reporting a site, `wider` where it starts, `moved` where a
declaration followed its file in git's own rename, `unknown` where the table's own format does not
decide it, and the sources it could not read, named rather than counted as empty. It lists and never
fails: adding an allowance has no gate of its own, so this block is the one place a quiet widening
shows up. In a Trunk batch the tree also carries the batches queued ahead of it, so a line may belong
to one of them.

Adding is quiet and removing is not. An entry that disappears narrows what the checker still
reports, so it carries its own record in the pull request body; every added, removed, modified or
moved declaration is listed, and a removal is never answered by a pull request that did not make
it. [The allowance-removal gate](removal-gate.md) owns the
line's shape, the batch rule and what an unreadable record does.

Parent: [the checker](../checker.md).
