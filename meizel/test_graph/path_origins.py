"""Statically visible path origins for the test dependency graph."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

__all__ = ["scan_path_origins"]

_PATH_TYPES = frozenset({"pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"})
_CWD_CALLS = frozenset(
    {"os.getcwd", "os.getcwdb", "os.path.abspath", *[f"{kind}.cwd" for kind in _PATH_TYPES]}
)
_PATH_METHODS = frozenset(
    {
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "open",
        "exists",
        "is_file",
        "is_dir",
        "is_symlink",
        "stat",
        "lstat",
        "resolve",
        "glob",
        "rglob",
        "iterdir",
    }
)
_PATH_FUNCTIONS = frozenset(
    {
        "open",
        "builtins.open",
        "io.open",
        "os.open",
        "os.stat",
        "os.lstat",
        "os.listdir",
        "os.scandir",
        "os.walk",
        "os.access",
        "os.path.exists",
        "os.path.isfile",
        "os.path.isdir",
        "os.path.lexists",
        "os.path.realpath",
        "glob.glob",
        "glob.iglob",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.copymode",
        "shutil.copystat",
        "sqlite3.connect",
    }
)
_CWD_DEFAULTS = frozenset({"os.listdir", "os.scandir"})
_PATH_KEYWORDS = frozenset(
    {"file", "path", "filename", "pathname", "top", "src", "dst", "database"}
)
_PROC_CWD = ("/proc/self/cwd", "/proc/thread-self/cwd")
_SQL_EXECUTE = frozenset({"execute", "executemany", "executescript"})
_SQL_ATTACH = re.compile(r"\bATTACH\b", re.IGNORECASE | re.ASCII)


@dataclass(frozen=True, slots=True)
class _Origin:
    kind: str
    value: str = ""


@dataclass(frozen=True, slots=True)
class _Facts:
    resources: set[str] = field(default_factory=set[str])
    sites: set[tuple[int, str]] = field(default_factory=set[tuple[int, str]])
    imported_members: set[str] = field(default_factory=set[str])


def _dotted(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute) and (base := _dotted(expr.value)):
        return f"{base}.{expr.attr}"
    return ""


def _aliases(tree: ast.Module) -> dict[str, str]:
    names: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                head = alias.name.split(".", 1)[0]
                names.setdefault(alias.asname or head, set()).add(
                    alias.name if alias.asname else head
                )
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if alias.name != "*":
                    names.setdefault(alias.asname or alias.name, set()).add(
                        f"{node.module}.{alias.name}"
                    )
    return {name: next(iter(targets)) for name, targets in names.items() if len(targets) == 1}


def _canonical(expr: ast.expr, aliases: Mapping[str, str]) -> str:
    dotted = _dotted(expr)
    head, dot, tail = dotted.partition(".")
    builtin = f"pathlib.{head}" if head in {"Path", "PosixPath", "WindowsPath"} else head
    return aliases.get(head, builtin) + dot + tail


def _literal(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, str):
            return expr.value
        if isinstance(expr.value, bytes):
            return expr.value.decode("utf-8", errors="replace")
    if isinstance(expr, ast.JoinedStr) and expr.values:
        return _literal(expr.values[0])
    return None


def _is_absolute(value: str) -> bool:
    return value.startswith(("/", "\\")) or (
        len(value) >= 2 and value[0].isascii() and value[0].isalpha() and value[1] == ":"
    )


def _source(value: str, *, complete: bool) -> _Origin:
    if any(value.startswith(f"{base}/") or (complete and value == base) for base in _PROC_CWD):
        return _Origin("proc-cwd")
    if _is_absolute(value):
        return _Origin("absolute")
    if not value or (
        not complete and value[0].isascii() and value[0].isalpha() and len(value) == 1
    ):
        return _Origin("unknown")
    return _Origin("relative", value)


def _repo_parent(origin: _Origin, count: int) -> _Origin:
    if origin.kind != "repo":
        if origin.kind == "proc-cwd":
            return _Origin("unknown")
        return origin
    parts = origin.value.split("/") if origin.value else []
    if count < 0 or count > len(parts):
        return _Origin("file-escape")
    return _Origin("repo", "/".join(parts[: len(parts) - count]))


def _join(left: _Origin, right: ast.expr) -> _Origin:
    if left.kind == "repo":
        if isinstance(right, ast.Constant) and isinstance(right.value, str):
            suffix = right.value
            parts = suffix.split("/")
            if not _is_absolute(suffix) and "\\" not in suffix and ".." not in parts:
                return _Origin(
                    "repo", "/".join(filter(None, [left.value, *(p for p in parts if p != ".")]))
                )
        return _Origin("file-escape")
    if left.kind == "file-escape":
        return left
    if (
        isinstance(right, ast.Constant)
        and isinstance(right.value, str)
        and _is_absolute(right.value)
    ):
        return _source(right.value, complete=True)
    return left


def _origin(
    expr: ast.expr, path: str, aliases: Mapping[str, str], bindings: Mapping[str, _Origin]
) -> _Origin:
    if isinstance(expr, ast.Name):
        if expr.id in bindings:
            return bindings[expr.id]
        if expr.id == "__file__":
            return _Origin("repo", path)
    if (literal := _literal(expr)) and (
        not isinstance(expr, ast.JoinedStr)
        or not any(
            isinstance(part, ast.FormattedValue) and _mentions_file(part, bindings)
            for part in expr.values
        )
    ):
        return _source(literal, complete=isinstance(expr, ast.Constant))
    if isinstance(expr, ast.NamedExpr):
        return _origin(expr.value, path, aliases, bindings)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return _join(_origin(expr.left, path, aliases, bindings), expr.right)
    if isinstance(expr, ast.Attribute) and expr.attr == "parent":
        return _repo_parent(_origin(expr.value, path, aliases, bindings), 1)
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.value, ast.Attribute)
        and expr.value.attr == "parents"
        and isinstance(expr.slice, ast.Constant)
        and type(expr.slice.value) is int
    ):
        return _repo_parent(
            _origin(expr.value.value, path, aliases, bindings),
            expr.slice.value + 1 if expr.slice.value >= 0 else -1,
        )
    if isinstance(expr, ast.Call):
        name = _canonical(expr.func, aliases)
        if name in _PATH_TYPES and not expr.keywords:
            origin = (
                _origin(expr.args[0], path, aliases, bindings)
                if expr.args
                else _Origin("relative", ".")
            )
            for segment in expr.args[1:]:
                origin = _join(origin, segment)
            return origin
        if name in {"str", "os.fspath", "os.path.realpath"} and len(expr.args) == 1:
            return _origin(expr.args[0], path, aliases, bindings)
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "resolve":
            return _origin(expr.func.value, path, aliases, bindings)
        if (
            isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "with_name"
            and (name_arg := _argument(expr, frozenset({"name"}))) is not None
            and isinstance(name_arg, ast.Constant)
            and isinstance(name_arg.value, str)
            and name_arg.value not in {"", ".", ".."}
            and not _is_absolute(name_arg.value)
            and "/" not in name_arg.value
            and "\\" not in name_arg.value
        ):
            base = _repo_parent(_origin(expr.func.value, path, aliases, bindings), 1)
            return _join(base, name_arg)
    return _Origin("file-escape" if _mentions_file(expr, bindings) else "unknown")


def _mentions_file(expr: ast.AST, bindings: Mapping[str, _Origin]) -> bool:
    return any(
        isinstance(node, ast.Name)
        and (
            node.id == "__file__"
            or (
                (known := bindings.get(node.id)) is not None
                and known.kind in {"repo", "file-escape"}
            )
        )
        for node in ast.walk(expr)
    )


def _argument(call: ast.Call, names: frozenset[str]) -> ast.expr | None:
    if call.args:
        return call.args[0]
    return next((kw.value for kw in call.keywords if kw.arg in names), None)


def _explicit(call: ast.Call, names: frozenset[str]) -> ast.expr | None:
    return next(
        (
            kw.value
            for kw in call.keywords
            if kw.arg in names
            and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
        ),
        None,
    )


def _path_operands(call: ast.Call, name: str) -> tuple[ast.expr, ...]:
    if name in _PATH_FUNCTIONS:
        if (
            name in {"glob.glob", "glob.iglob"}
            and (root := _explicit(call, frozenset({"root_dir"}))) is not None
        ):
            return (root,)
        path = _argument(call, frozenset({"src"}) if name.startswith("shutil.") else _PATH_KEYWORDS)
        paths = () if path is None else (path,)
        if name.startswith("shutil."):
            dst = call.args[1] if len(call.args) > 1 else _explicit(call, frozenset({"dst"}))
            if dst is not None and dst is not path:
                paths = (*paths, dst)
        return paths
    if isinstance(call.func, ast.Attribute) and call.func.attr in _PATH_METHODS:
        return (call.func.value,)
    return ()


# Collect simple path aliases within a lexical suite. Names with other possible
# bindings are left unresolved instead of borrowing a path from an outer scope.
def _suite_bindings(
    body: Sequence[ast.stmt],
    path: str,
    aliases: Mapping[str, str],
    outer: Mapping[str, _Origin],
    parameters: Sequence[ast.arg] = (),
) -> dict[str, _Origin]:
    writes: dict[str, int] = {}
    for stmt in body:
        for node in ast.walk(stmt):
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                writes[node.id] = writes.get(node.id, 0) + 1
    bindings = {name: value for name, value in outer.items() if name not in writes}
    for param in parameters:
        bindings[param.arg] = _Origin("unknown")
    for stmt in body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target, value = stmt.target, stmt.value
        else:
            continue
        if isinstance(target, ast.Name) and writes[target.id] == 1:
            bindings[target.id] = _origin(value, path, aliases, bindings)
    return bindings


class _Scan(ast.NodeVisitor):
    def __init__(self, path: str, aliases: dict[str, str]) -> None:
        self.path = path
        self.aliases = aliases
        self.bindings: dict[str, _Origin] = {}
        self.facts = _Facts()

    def suite(self, body: list[ast.stmt], parameters: Sequence[ast.arg] = ()) -> None:
        outer = self.bindings
        self.bindings = _suite_bindings(body, self.path, self.aliases, outer, parameters)
        for stmt in body:
            self.visit(stmt)
        self.bindings = outer

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        args = node.args
        for header in (*node.decorator_list, *node.type_params, args):
            self.visit(header)
        if node.returns is not None:
            self.visit(node.returns)
        varargs = tuple(a for a in (args.vararg, args.kwarg) if a is not None)
        self.suite(node.body, (*args.posonlyargs, *args.args, *args.kwonlyargs, *varargs))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for header in (*node.decorator_list, *node.type_params, *node.bases, *node.keywords):
            self.visit(header)
        self.suite(node.body)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        dotted = _dotted(node)
        root, _, _ = dotted.partition(".")
        if root in self.aliases:
            self.facts.imported_members.add(_canonical(node, self.aliases))
            # An intermediate attribute is part of identifying this symbol.
            return
        self.visit(node.value)

    def visit_Call(self, node: ast.Call) -> None:
        name = _canonical(node.func, self.aliases)
        tail = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        arg = _argument(node, _PATH_KEYWORDS)
        if name in _CWD_CALLS or (
            name in _CWD_DEFAULTS
            and (arg is None or (isinstance(arg, ast.Constant) and arg.value is None))
        ):
            self.facts.sites.add((node.lineno, "current-working-directory"))

        if tail == "enable_load_extension" or name == "sqlite3.enable_load_extension":
            self.facts.sites.add((node.lineno, "sqlite-load-extension"))
        if tail in _SQL_EXECUTE:
            sql = _argument(node, frozenset({"sql", "sql_script"}))
            if (
                isinstance(sql, ast.Constant)
                and isinstance(sql.value, str)
                and _SQL_ATTACH.search(sql.value)
            ):
                self.facts.sites.add((node.lineno, "sqlite-attach"))

        for operand in _path_operands(node, name):
            origin = _origin(operand, self.path, self.aliases, self.bindings)
            if origin.kind == "repo":
                resource = _glob_resource(node, name, tail, origin.value)
                if resource is not None:
                    self.facts.resources.add(resource)
                else:
                    self.facts.sites.add((node.lineno, "unresolved-file-anchor"))
            elif origin.kind == "file-escape":
                self.facts.sites.add((node.lineno, "unresolved-file-anchor"))
            elif origin.kind == "proc-cwd":
                self.facts.sites.add((node.lineno, "proc-working-directory"))
            elif origin.kind == "relative" and not _explicit_path_base(node, name, origin.value):
                self.facts.sites.add((node.lineno, "relative-path"))

        self.generic_visit(node)


def _glob_resource(call: ast.Call, name: str, method: str, anchor: str) -> str | None:
    if name in {"glob.glob", "glob.iglob"} and _explicit(call, frozenset({"root_dir"})) is None:
        # The path operand includes the pattern. The stable dependency is
        # the directory before the first wildcard, including its membership.
        prefix: list[str] = []
        for part in anchor.split("/"):
            if any(char in part for char in "*?["):
                break
            prefix.append(part)
        return "/".join(prefix)
    if method not in {"glob", "rglob", "iglob"} and name not in {"glob.glob", "glob.iglob"}:
        return anchor
    pattern = _argument(call, frozenset({"pattern", "pathname"}))
    if pattern is None and name not in {"glob.glob", "glob.iglob"}:
        return anchor
    if (
        isinstance(pattern, ast.Constant)
        and isinstance(pattern.value, str)
        and not _is_absolute(pattern.value)
        and "\\" not in pattern.value
        and ".." not in pattern.value.split("/")
    ):
        return anchor
    return None


def _explicit_path_base(call: ast.Call, name: str, value: str) -> bool:
    if name == "sqlite3.connect":
        return value == ":memory:" or (
            value.startswith("file:")
            and ((path := value[5:].split("?", 1)[0]) in {"", ":memory:"} or _is_absolute(path))
        )
    return (
        name
        in {
            "os.open",
            "os.stat",
            "os.lstat",
            "os.access",
            "glob.glob",
            "glob.iglob",
        }
        and _explicit(call, frozenset({"dir_fd"})) is not None
    )


def scan_path_origins(path: str, tree: ast.Module) -> _Facts:
    scanner = _Scan(path, _aliases(tree))
    scanner.suite(tree.body)
    return scanner.facts
