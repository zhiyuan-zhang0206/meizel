# Repository-independent package resolution

An analyzed repository declares its source packages. Compiler provenance belongs
to the checker installation, so adding an application and its dependency lockfile
cannot change the compiler executing the analysis. Existing single-package
installation policies retain their compiler selection.

Both TypeScript adapters expose workspace packages to their existing resolver as
in-memory package links. This preserves package entry-point and export semantics
without installing dependency trees or generating files. Using package-name aliases
to source directories would bypass export boundaries and make build and analysis
disagree about private subpaths.

Standalone Python ownership is a source-graph concern. Release environments,
dependency extras, lockfiles, typing and test runners are CI concerns, so those
settings are no longer prerequisites for discovering Python source.

Cross-repository verification exposed a pre-existing Rust discrepancy for optional
property access on namespace imports. Rust now follows those accesses through its
chain-expression wrapper, preserving the same workspace edge as ordinary property
access.
