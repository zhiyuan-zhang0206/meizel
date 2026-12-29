# Test cache path origins

The test cache now asks whether the source exposes a filesystem path origin. A read from a parameter
alone says nothing about where the caller got that path. Marking every such read as ambient caused
widely imported libraries to widen closures for unrelated tests. Pure construction of a path fragment
is useful for naming children and symlink targets, so the policy marks relative paths when visible
file operations consume them.

A path rooted in \`__file__\` has a reproducible location in the checkout. Inline uses need the same
resource edges as named anchors, including probes for currently absent inputs and directory traversal.
Path expressions the scanner cannot resolve remain eligible only for whole-tree reuse.

Third-party effects belong to project policy because the checker does not own the source and build
options of every dependency. A module declaration covers its namespace. More specific declarations
allow a project to express exceptions for named imports. An opt-in unsafe default lets projects
require explicit declarations once their import boundary is modeled. The permissive default supports
initial adoption but assumes projects account for unmodeled effects.

A Python audit hook can reveal missing dependencies in a report. Negative existence checks and
native database reads can affect results without producing the needed audit event, so a prior trace
does not certify a bounded closure. The cache continues using static facts and the project's declared
effects.
