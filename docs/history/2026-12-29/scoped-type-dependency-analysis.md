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
