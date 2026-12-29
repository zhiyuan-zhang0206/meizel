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

## Review findings

A runtime contract can reach source code that no runner would discover as a
test. Its resolved imports and anchored resources therefore participate in the
same closure as a test's own imports. Unanchored reads and unsafe external
effects follow the producer into its consumers. A contract supplies no evidence
of the producer's working directory, so an input relative to that directory
prevents reuse through the contract.

File executability is part of the snapshot and of dependent result keys. Direct
invocation can fail after a permission-only edit to a script with identical
bytes. A pass also retains the receipt's UTC completion day so replaying the
original report cannot renew its lifetime.

The [test input content and execution decision](test-input-content-and-execution.md)
refines which properties a contract edge carries.

The [runner batch decision](runner-batches-and-writable-checkouts.md) refines
how complete batches earn file passes and how the host proves snapshot identity
in a writable checkout.
