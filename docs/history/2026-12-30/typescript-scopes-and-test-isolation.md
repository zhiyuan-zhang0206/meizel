# Derive TypeScript scopes and model test isolation

Package directories are a better default unit of governance than individual
source directories. New source directories enter the checks with their owning
package, so normal development does not require concurrent edits to a scope
whitelist. Explicit scopes remain useful for incremental adoption.

A runtime setup can block browser network access for many tests at once. Model
that as a repository guarantee about specific globals so transitive production
code retains its actual effect classification in other runners and repositories.
Use explicit native test paths for suites that exercise real I/O. Network
libraries retain their independent effects.

The result cache reuses a whole test file after evidence of a complete pass.
Deterministic registration syntax can construct several cases without altering
that unit of reuse. Skips, focused tests and registration driven by inputs the
cache cannot account for remain ineligible.

A constant binding can still hold mutable data. The registration proof needs
closed table values and read-only projections because an escaped row can change
the cases a later registration collects.

Version 0.18.0 ships the TypeScript checker and test selection changes together
with the test-cache CI primitives. The wheel examples point to the same release
as the package metadata and lock files.
