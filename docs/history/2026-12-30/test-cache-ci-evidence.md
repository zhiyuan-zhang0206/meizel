# Test cache evidence in CI

A runner invocation and a Git snapshot already define the input identity of a
cache plan. Expose that identity directly so CI can observe it at either
boundary without inventing a test selection or parsing a plan.

The host still owns collection, scheduling, dependencies, and test execution.
Observation captures the two checkout boundaries around the host's command.
It preserves the runner's output and exit status even when evidence collection
fails. Attestation assembles the existing v2 receipt from matching boundary
observations and the reports they bind. Keeping the receipt also allows review
and recording in a separate job.

A snapshot pair detects edits that persist to a boundary. The host supplies
isolation and determinism, including protection against changes restored during
the run. The host also submits all shards of the intended execution. File
membership in JUnit cannot prove that an omitted shard had no additional cases.
