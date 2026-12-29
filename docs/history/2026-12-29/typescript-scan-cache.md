# Persist TypeScript dependency scan facts

Impact queries, runner discovery and cache planning repeatedly analyze the same
checkout. The expensive work is the compiler or parser and resolver, while the
queries still need to build their own projections over the resulting facts. A
cache of command output would bind reuse to one projection and would offer no
evidence that the query preserved its analysis coverage.

Store completed dependency scans in the existing clone-local SQLite cache.
Use separate record namespaces for the two scanners. Invalidate a scan when
the toolchain, scan mode, resolver options, admitted paths, or their bytes
change. Resolved scans retain the entire admitted content boundary to account for
nonstandard local configuration paths. The planner can reuse its input digests
for lookup. The Rust scanner also stores each file's syntax and binding facts
before resolution, so an edit to another source leaves that record reusable.

The TypeScript compiler binds a program, even when module loading is disabled.
A global declaration can change what an unchanged identifier means. Reuse
per-file syntax and binding facts only for external modules without module
declarations whose observed symbol lookups all resolve to local declarations.
Resolve those retained facts against the current project and package state.

On separate synthetic checkouts with 361 TypeScript sources, the three query
entry points emitted the same bytes with cold, warm and disabled caches. Each
scanner stored 722 source records for the two scan modes. Editing one source
added one record in the mode queried, while the other files kept their records.
Across three Python processes per command, median warm times were 0.230 s for
impact, 0.181 s for tests and 0.178 s for planning, compared with 0.453 s,
0.431 s and 0.379 s with the cache disabled. This fixture does not establish a
latency bound for larger projects.
