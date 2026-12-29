# Supported dependency toolchains

Dependency ownership and result reuse require a consistent account of the
project boundary, workspace membership, and resolved dependencies. Partial
interpretations of alternative toolchains could make an unsupported input
look like a complete installation description.

The supported dependency model is uv for Python and pnpm for TypeScript
and JavaScript. Ordinary repository files remain available to the file graph
and explicit contracts. Pytest configuration governs collection within an
existing project. The repository root remains the default pytest scope.
