"""Threat 11: text from the database put into HTML by hand.

Another user may have typed it. Request data is followed by the Semgrep rule; this check
covers what was stored first, such as a recipe's title.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Repo

_SINKS = {"HttpResponse", "HTMLResponse", "mark_safe", "Markup"}
_TEXT = re.compile(
    r"(?i)title|name|body|text|description|content|bio|note|comment|message|caption|steps|address"
)
_TAG = re.compile(r"<[a-zA-Z/]")


def _pages(function: t.Function):
    """The values that are sent to a browser as HTML."""
    for node in t.walk(function):
        if isinstance(node, ast.Call) and t.dotted(node.func).split(".")[-1] in _SINKS:
            kind = t.text_of(t.keyword(node, "content_type") or t.keyword(node, "media_type"))
            value = node.args[0] if node.args else t.keyword(node, "content")
            if value and (not kind or "html" in kind):
                yield value
        elif isinstance(node, ast.Return) and t.routes(function):
            if isinstance(node.value, ast.JoinedStr):  # Flask sends a returned text as a page
                yield node.value


def _unescaped(function: t.Function):
    """Lines of f-strings with HTML that hold a text field of a database row."""
    rows: set[str] = set()
    values: dict[str, list[ast.expr]] = {}
    for targets, value in t.assignments(function):
        parts = (n for n in ast.walk(value) if isinstance(n, ast.Call))
        from_rows = isinstance(value, ast.Name) and value.id in rows
        if from_rows or (
            not isinstance(value, ast.JoinedStr)
            and any(t.DATABASE.search(t.dotted(n.func)) for n in parts)
        ):
            rows.update(targets)
        for name in targets:
            values.setdefault(name, []).append(value)
    todo = list(_pages(function))
    seen: set[str] = set()
    for value in todo:  # the list grows while we follow variables
        for node in ast.walk(value):
            if isinstance(node, ast.Name) and node.id not in seen:
                seen.add(node.id)
                todo += values.get(node.id, [])
            if not isinstance(node, ast.JoinedStr):
                continue
            if not any(_TAG.search(t.text_of(part)) for part in node.values):
                continue
            for part in node.values:
                if not isinstance(part, ast.FormattedValue):
                    continue
                inner = part.value
                if isinstance(inner, ast.Attribute):
                    field = inner.attr
                elif isinstance(inner, ast.Subscript):
                    field = t.text_of(inner.slice)
                else:
                    continue
                if t.dotted(inner.value) in rows and _TEXT.search(field):
                    yield node.lineno


def check(repo: Repo) -> list[Finding]:
    findings = []
    for path, _, tree in t.trees(repo):
        lines = {line for function in t.functions(tree) for line in _unescaped(function)}
        for line in sorted(lines):
            findings.append(
                t.finding(
                    "t11.python-stored-html", path, line,
                    "Text from the database is put into the page as real HTML. If a user typed "
                    "it, their script runs in other visitors' browsers.",
                    "Show it with a template ({{ text }} escapes by itself), or wrap it: "
                    "django.utils.html.escape(text), markupsafe.escape(text) or "
                    "html.escape(text).",
                    "CWE-79: Improper Neutralization of Input During Web Page Generation "
                    "(Cross-site Scripting)",
                    "A05:2025 Injection",
                )
            )  # fmt: skip
    return findings
