# Runner selection and result evidence

Test selection and cache planning use the file consumption graph in opposite
directions. That relationship allows a runtime contract, setup script, or
workspace package input to select a test through the same edges used in its
result key. Runner discovery supplies file membership and configured inputs.
A checkout without directory manifests can start with the runner's standard
configuration conventions.

An inventory from the real runner and its execution description are required
before the planner can offer a reuse key. Static source analysis cannot establish
the complete collection, installed transitive dependencies, or isolation of an
actual runner invocation. Missing evidence leaves all candidates runnable.

The runner's exit status remains authoritative. A Vitest JSON report can show
passing files and assertions even when an unhandled exception makes the runner
exit unsuccessfully. A recording therefore binds a complete report to the
specific plan, attempted files, and immutable snapshot, and rejects a partial
or unsuccessful execution before writing any passes.

Existing recorded passes were produced without that evidence. Version-one
imports are admitted to their original namespace and never satisfy a
version-two key.
