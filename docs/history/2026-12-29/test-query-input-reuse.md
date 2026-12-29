# Reusing test query inputs

A test plan commits to the bytes and executable modes of its entire admitted
snapshot. Git blob IDs alone cannot establish that identity because checkout
filters can change the bytes and because the snapshot can include admitted
untracked files. The digest cache reopens each input and reuses a previous
digest only when its filesystem identity is stable and matches. Recent inputs
are read in full to account for coarse timestamps.

The TypeScript scan verifies its cache identity after a miss. That verification
can reuse the same file digest observations as the planner, while it still
checks every admitted input and leaves the scan uncached if the identity
changed.

Pytest selection remains the source of truth for each test's byte inputs and
unbounded reasons. Many files select the same set of tests. The graph stores
that set of consumers once for those files, avoiding repeated edges without
changing which byte changes can invalidate a result.
