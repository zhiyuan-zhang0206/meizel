# Active test cache receipts

Active runs execute the files in a selected plan's run list. Only shadow runs
rerun cache hits to audit them. Both modes still verify the exact required file
set, report digests, and runner result. Readers accept the earlier v2
`selected` spelling for active execution.

An empty active run has no reports to bind. The attester checks a fresh, clean
checkout boundary using the plan's runner, package and explicit execution
inputs before issuing an empty receipt. The receipt makes no new pass claims.

The invocation fingerprint describes the behavior and environment of the
runner. The child command receives the planned filenames separately. A
change in cache hits therefore changes the file selection without changing
the invocation fingerprint.
