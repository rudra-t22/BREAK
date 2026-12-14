"""Fixer: yaml.load(...) -> yaml.safe_load(...).

    yaml.load(f, Loader=yaml.FullLoader)   ->  yaml.safe_load(f)
    y.load_all(f, yaml.Loader)             ->  y.safe_load_all(f)

Why libcst and not text replace or the stdlib `ast` module?
  * A regex can't tell `yaml.load(` in code from the same text in a string or
    comment, and can't find the matching `)` of a call that spans lines.
  * `ast` understands the code but throws away comments and formatting, so
    writing it back out would reformat the user's whole file.
  * libcst is a *concrete* syntax tree: it understands the code AND keeps every
    space and comment, so the diff contains only the lines we meant to change.

The fixer refuses (returns None) whenever the safe rewrite might change what
the program does: custom loaders, *args/**kwargs, or `from yaml import load`.
"""

from __future__ import annotations

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

from guard.models import Finding

RENAMES = {"load": "safe_load", "load_all": "safe_load_all"}

# Loaders whose behaviour safe_load reproduces, apart from refusing to build
# arbitrary Python objects (which is the point). A custom Loader subclass might
# register extra constructors the app relies on, so we don't touch those.
KNOWN_LOADERS = {"Loader", "FullLoader", "UnsafeLoader", "CLoader", "CFullLoader", "CUnsafeLoader"}


class _NotSafeToFix(Exception):
    pass


class _Rewriter(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, finding: Finding, source: str) -> None:
        # Finding columns are 1-based UTF-8 byte positions; libcst wants 0-based
        # character positions. Matching start AND end picks out exactly one call
        # (`yaml.load(x).get(k)` has two Call nodes that start at the same place).
        lines = source.splitlines()
        self.target = (
            finding.start_line,
            _char_col(lines, finding.start_line, finding.start_col),
            finding.end_line,
            _char_col(lines, finding.end_line, finding.end_col),
        )
        self.rewrites = 0

    def leave_Call(self, original: cst.Call, updated: cst.Call) -> cst.BaseExpression:
        pos = self.get_metadata(PositionProvider, original)
        here = (pos.start.line, pos.start.column, pos.end.line, pos.end.column)
        if here != self.target:
            return updated

        func = updated.func
        if not isinstance(func, cst.Attribute) or func.attr.value not in RENAMES:
            # e.g. `from yaml import load; load(f)` - renaming would need a new import.
            raise _NotSafeToFix("call is not of the form <module>.load(...)")
        if any(arg.star for arg in updated.args):
            raise _NotSafeToFix("*args / **kwargs: can't see which Loader is used")

        kept: list[cst.Arg] = []
        positional = 0
        for arg in updated.args:
            is_loader = (arg.keyword is not None and arg.keyword.value == "Loader") or (
                arg.keyword is None and positional == 1
            )
            if arg.keyword is None:
                positional += 1
            if is_loader:
                if _loader_name(arg.value) not in KNOWN_LOADERS:
                    raise _NotSafeToFix("custom Loader: behaviour may depend on it")
                continue  # drop it: safe_load picks its own loader
            kept.append(arg)

        if kept and kept[-1] is not updated.args[-1]:
            kept[-1] = _new_last_arg(kept[-1], dropped=updated.args[-1])

        self.rewrites += 1
        new_func = func.with_changes(attr=cst.Name(RENAMES[func.attr.value]))
        return updated.with_changes(func=new_func, args=kept)


def _char_col(lines: list[str], line: int, byte_col: int) -> int:
    """1-based byte column -> 0-based character column.

    "é" is one character but two bytes in UTF-8, so on a line like
    `x = "café"; yaml.load(s)` the two counts differ.
    """
    if not 1 <= line <= len(lines):
        return -1
    prefix = lines[line - 1].encode("utf-8")[: byte_col - 1]
    return len(prefix.decode("utf-8", errors="ignore"))


def _new_last_arg(last: cst.Arg, dropped: cst.Arg) -> cst.Arg:
    """Tidy up after removing the final argument of a call.

    Single line:  `load(f, Loader=X)`  -> `load(f)`   (take the dropped arg's ending)
    Multi-line:   the whitespace after `f,` may hold a comment, so keep it and
                  only borrow the indentation that sat before the closing `)`.
    """
    ws = last.comma.whitespace_after if isinstance(last.comma, cst.Comma) else None
    if isinstance(ws, cst.ParenthesizedWhitespace):
        if isinstance(dropped.comma, cst.Comma):
            tail = dropped.comma.whitespace_after
        else:
            tail = dropped.whitespace_after_arg
        if isinstance(tail, cst.ParenthesizedWhitespace):
            ws = ws.with_changes(last_line=tail.last_line)
        return last.with_changes(comma=last.comma.with_changes(whitespace_after=ws))
    return last.with_changes(comma=dropped.comma, whitespace_after_arg=dropped.whitespace_after_arg)


def _loader_name(node: cst.BaseExpression) -> str | None:
    """`yaml.FullLoader` -> 'FullLoader'; `FullLoader` -> 'FullLoader'."""
    if isinstance(node, cst.Attribute):
        return node.attr.value
    if isinstance(node, cst.Name):
        return node.value
    return None


class YamlSafeLoadFixer:
    name = "yaml-safe-load"

    def apply(self, source: str, finding: Finding) -> str | None:
        try:
            module = cst.parse_module(source)
        except cst.ParserSyntaxError:
            return None
        rewriter = _Rewriter(finding, source)
        try:
            new_module = MetadataWrapper(module).visit(rewriter)
        except _NotSafeToFix:
            return None
        if rewriter.rewrites != 1:
            return None  # finding didn't line up with exactly one call: don't guess
        return new_module.code
