# Bound incomplete TypeScript analysis by package

An unresolved input in one installation domain previously made impact queries
fall back across the checkout. The same diagnostics blocked cache plans for
unrelated runner profiles. Attribute incomplete analysis to package ownership
and follow consumption edges when determining which diagnostics apply. Attach
an import's provider pins to the importing file so an independent script does
not create a package-wide dependency through a shared installation.

TypeScript project and package resolution use tracked inputs. Explicit
installation-only aliases belong to package pins. Accept directory URLs as
path anchors and use a tracked source in place of an absent workspace build
output when the package configuration or source layout establishes the mapping.
These choices keep analysis meaningful in a clean checkout before application
dependencies are installed or workspace packages are built.

A dynamic import leaves the importer's input set unproven. Model candidate
inputs as the files of its package and workspace providers, and mark the
importer and its consumers unbounded for result reuse. Independently proven
tests in the same package can still receive keys. Reserve package fallback for
structural failures such as unresolved static imports or unreadable project
configuration.

The binary wheel backend rejected a Python console script declared alongside
the existing engine binary. Keep the binary wheel layout and ship a small
native launcher for the standard command name. It replaces itself with the
installed engine so the wheel carries one copy of the dependency scanner.
