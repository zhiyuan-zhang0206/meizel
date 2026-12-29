# Standalone Python Projects

The `standalone` role lets a repository govern independent Python projects without
putting them in the root wheel or environment. `meizel roles projects` provides their
validated directory inventory to CI. Each repository chooses how to install
dependencies, type-check and test those projects.

A project can declare its boundaries with `pyproject.toml` or a
`requirements*.txt` file. Requirement lists beneath an existing project can
describe separate environments of that project. Explicit Hatch wheel packages
define that project's import names. Otherwise the checker reads conventional
packages under `src/` or in the project directory. These names resolve to the
same physical paths as relative imports within the project. Different projects
must have unambiguous ownership, and Python source inside a standalone role
must belong to a project.

The checker reads admitted files for the dependency graph. Installers own
lockfiles, dependency extras, editable installs and their runtime search paths.
