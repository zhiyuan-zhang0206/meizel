# Test input content and execution

A directory reader may inspect the bytes of a script it never executes. A
consumer of that directory must rebuild its key when the script changes.
The script's own unanchored reads and external effects do not belong to
the consumer.

The graph treats an explicit contract input, a resource read, or an already
resolved closure member as file content. Those inputs end at the file bytes.
Execution dependencies can carry behavior onward. Python obtains its
unbounded reasons from the pytest dependency analysis, which already accounts
for fixture setup, external effects and path origins. Reapplying source-level
rules to every file in that closure made one root fixture appear to govern
the cacheability of every collected test.

A contract that covers a separately launched process lists the files it
consumes or a directory containing them. A contract does not assert that a
source file is loaded as code or supply a working directory for that process.

Contracts still account for the declared source's installation pins. A lockfile
can change the producer's behavior without a source edit even though the
producer's execution facts are outside the consumer's dependency analysis.

The existing pytest evidence also covers exact script reads that tests can
copy into an executable and launch. Keeping those closure decisions preserves
the conservative result for such tests. The shared graph does not infer
execution from browsing a directory or from a declared contract.
