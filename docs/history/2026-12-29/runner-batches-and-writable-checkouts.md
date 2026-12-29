# Runner batches and writable checkouts

A receipt binds every report in an invocation to the planned inputs. Record
eligibility is then determined per test file. Optional tests can produce a
complete, successful runner invocation that contains both fully passing files
and files with skips. The passing files earned reusable results. Missing
reports, inconsistent evidence, global errors and a nonzero runner exit still
invalidate the batch.

The unit of result reuse is a file. Testcase display names cannot serve as
identities because parametrization and independent tests may produce the same
title. Pytest shards can split a file's cases across reports. The host supplies
all the shards, and their cases are combined before deciding whether a file
passed. Vitest reports a file once per project, so multiple reports of a file
remain ambiguous.

A trusted host can attest to the runner's input snapshot before and after a
writable run. This supports ordinary CI checkouts and detects changes present
at either observation. Isolation and determinism remain separate attestations.
The two snapshots alone cannot detect a temporary input edit restored before
the run completed.
