from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from meizel.graph.model import MeizelError
from meizel.graph.universe import SourceTree

SOURCE_LOCK = "pnpm-lock.yaml"
NODE_MODULES = "node_modules"
PNPM_METADATA = (NODE_MODULES, ".modules.yaml")
TREE_LOCK = (NODE_MODULES, ".pnpm", "lock.yaml")


class FrontendDeps(StrEnum):
    READY = "ready"
    MISSING = "missing"
    NPM_ERA = "npm-era"
    LOCK_CHANGED = "lock-changed"


class FrontendDepsError(MeizelError):
    pass


@dataclass(frozen=True)
class FrontendObservation:
    node_modules: bool
    pnpm_metadata: bool
    installed_lock: str | None
    source_lock: str | None


# The four facts that decide whether a tree may be asked a TypeScript question, read through the
# caller's tree: whether node_modules exists, whether pnpm installed it, and the digests of the
# lockfile it installed against and of the lockfile the tree carries. The tree decides where the
# reads come from, so this module stays a decision.
# See meizel/docs/frontend-deps.md.
def observe(tree: SourceTree, frontend: Path) -> FrontendObservation:
    return FrontendObservation(
        node_modules=tree.is_dir(frontend / NODE_MODULES),
        pnpm_metadata=tree.is_file(frontend.joinpath(*PNPM_METADATA)),
        installed_lock=_digest(tree, frontend.joinpath(*TREE_LOCK)),
        source_lock=_digest(tree, frontend / SOURCE_LOCK),
    )


# The digest of one file, or None when it is not there: an absent lockfile and an unreadable one are
# the same answer to "was this tree installed for the lockfile the checkout carries".
def _digest(tree: SourceTree, path: Path) -> str | None:
    try:
        return hashlib.sha256(tree.read_bytes(path)).hexdigest()
    except OSError:
        return None


# One verdict per install shape, in the order the probes can tell them apart: no tree at all, a tree
# with no pnpm metadata (installed by npm), a tree pnpm built for another lockfile.
# See meizel/docs/frontend-deps.md.
def classify(observation: FrontendObservation) -> FrontendDeps:
    if not observation.node_modules:
        return FrontendDeps.MISSING
    if not observation.pnpm_metadata:
        return FrontendDeps.NPM_ERA
    if observation.installed_lock is None or observation.installed_lock != observation.source_lock:
        return FrontendDeps.LOCK_CHANGED
    return FrontendDeps.READY


def compiler_identity(tree: SourceTree) -> tuple[str, str | None, str, str] | None:
    """Identify the tool's compiler bytes and the install that supplies them."""
    frontend = tree.toolchain()
    if frontend is None:
        return None
    observation = observe(tree, frontend)
    if classify(observation) is not FrontendDeps.READY:
        return None
    compiler = frontend / NODE_MODULES / "typescript"
    manifest = _digest(tree, compiler / "package.json")
    implementation = _digest(tree, compiler / "lib/typescript.js")
    if manifest is None or implementation is None:
        return None
    return str(frontend), observation.source_lock, manifest, implementation


# A refusal names the state it found and the one command that ends it; a ready tree has no refusal,
# and asking for one is a programming error rather than a message.
# See meizel/docs/frontend-deps.md.
def refusal(state: FrontendDeps, frontend: Path) -> str:
    tree = frontend / NODE_MODULES
    reinstall = f"(cd {frontend} && pnpm install --frozen-lockfile)"
    if state is FrontendDeps.MISSING:
        return f"the TypeScript toolchain is not installed ({tree} is missing) — run: {reinstall}"
    if state is FrontendDeps.NPM_ERA:
        return (
            f"{tree} is an npm-era install (no pnpm metadata), "
            f"so its graph is not the one {SOURCE_LOCK} pins — re-run: {reinstall}"
        )
    if state is FrontendDeps.LOCK_CHANGED:
        return f"{tree} was installed for a different lockfile than {SOURCE_LOCK} — re-run: {reinstall}"
    raise ValueError(f"{state} is not a refusal")
