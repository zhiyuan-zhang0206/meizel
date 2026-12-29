# Dependency evidence for impact queries

Package manager locks describe installation domains. A lock can invalidate
multiple compiler projects inside a workspace, and an importing package can
consume the lock of a separate installation. Hiding this behind a repository
wide dependency fingerprint would invalidate unrelated packages on every
independent lockfile change.

Runtime contracts join the same reverse file graph as imports. This lets an
API document or migration reach a test through its ordinary consumer, including
across the Python and TypeScript boundary. Declaring the final test paths in a
second selector would hide intermediate consumers and force future cache plans
to duplicate the selection rules.

An explicit comparison revision contributes edges as well as paths. The same
specifier can resolve to different files after an alias or export change, and a
deleted producer can have consumers that only the old snapshot can identify.
The query projects the combined reachable set onto the current checkout.

Traditional Python text callers continue to use the Python import query unless
they declare runtime contracts or supply a comparison revision. A compiler
project is the TypeScript checking unit, while source files can be useful to
other analyzers. The JSON result carries both and reports when unavailable
inputs require a whole scope to be checked.

The repository smoke check distinguished directory links from unavailable
content. An unchanged tracked link into an admitted directory points to inputs
already present in the graph. A changed link, a broken link or a link outside
the checkout can introduce other inputs and requires conservative selection.

A bare third-party import consumes the installation domain, including packages
supplied transitively. Missing relative imports, repository aliases and
workspace exports still carry first-party evidence. They widen the known
package scope and retain links to any known provider.
