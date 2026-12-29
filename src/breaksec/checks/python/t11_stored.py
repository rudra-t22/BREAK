"""Threat 11: text from the database put into HTML by hand.

Another user may have typed it. Request data is followed by the Semgrep rule; this check
covers what was stored first, such as a recipe's title.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Label, Repo

_SINKS = {"HttpResponse", "HTMLResponse", "mark_safe", "Markup"}
_TEXT = re.compile(
    r"(?i)title|name|body|text|description|content|bio|note|comment|message|caption|steps|address"
)
_TAG = re.compile(r"<[a-zA-Z/]")
_WORDS = re.compile(
    r"HttpResponse|HTMLResponse|mark_safe|Markup|unsafe_allow_html|st\.html|components\.html"
    r"|return f[\"']"
)
# These leave HTML in a text as it is. Any other call may clean the text, so then we are quiet.
_KEEPS = {"str", "replace", "sub", "markdown", "join", "strip", "format", "split", "splitlines"}
_KEEPS |= {"lower", "upper", "title", "capitalize", "mark_safe", "Markup", "isinstance"}
_FILTERS = {"filter", "template_filter", "app_template_filter"}
_NUMBER = re.compile(r"(?i)rating|stars|count|number|score|percent|price|amount|date|size")


def _pages(function: t.Function):
    """The values that are sent to a browser as HTML."""
    for node in t.walk(function):
        if isinstance(node, ast.Call) and t.dotted(node.func).split(".")[-1] in _SINKS:
            kind = t.text_of(t.keyword(node, "content_type") or t.keyword(node, "media_type"))
            value = node.args[0] if node.args else t.keyword(node, "content")
            if value and (not kind or "html" in kind):
                yield value
        elif isinstance(node, ast.Call) and node.args:  # Streamlit
            unsafe = t.keyword(node, "unsafe_allow_html")
            if (isinstance(unsafe, ast.Constant) and unsafe.value is True) or t.dotted(
                node.func
            ) in ("st.html", "components.html"):
                yield node.args[0]
        elif isinstance(node, ast.Return) and t.routes(function):
            if isinstance(node.value, ast.JoinedStr):  # Flask sends a returned text as a page
                yield node.value


def _unescaped(function: t.Function):
    """Lines of f-strings with HTML that hold a text field of a database row."""
    rows: set[str] = set()
    values: dict[str, list[ast.expr]] = {}
    for targets, value in t.assignments(function):
        parts = (n for n in ast.walk(value) if isinstance(n, ast.Call))
        from_rows = t.dotted(value).split(".")[0] in rows  # rows, rows.data, row["author"]
        if from_rows or (
            not isinstance(value, ast.JoinedStr) and any(t.reads_database(n) for n in parts)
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


def _unsafe_filters(function: t.Function):
    """A template filter, {{ comment|bold }}, that calls its text safe without escaping it."""
    given = function.args.args[:1]
    named = {t.dotted(d).split(".")[-1] for d in function.decorator_list}
    if not given or not named & _FILTERS or _NUMBER.search(given[0].arg + function.name):
        return
    if given[0].annotation and {"int", "float"} & t.names(given[0].annotation):
        return
    calls = [n for part in function.body for n in t.walk(part) if isinstance(n, ast.Call)]
    if any(t.dotted(n.func).split(".")[-1] not in _KEEPS for n in calls):
        return
    text = {given[0].arg}
    for targets, value in t.assignments(function):
        if text & {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}:
            text.update(targets)
    for node in t.walk(function):
        if isinstance(node, ast.Call) and t.dotted(node.func).split(".")[-1] in _SINKS:
            if text & {n.id for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)}:
                yield node.lineno


def check(repo: Repo) -> list[Finding]:
    findings = []
    for path, _, tree in t.trees(repo, _WORDS):
        functions = t.functions(tree)
        # A filter doesn't show who wrote its text, so that is only something to check.
        lines = dict.fromkeys(
            (n for f in functions for n in _unsafe_filters(f)), Label.MANUAL_CHECK
        )
        stored = (n for f in [*functions, t.script(tree)] for n in _unescaped(f))
        lines |= dict.fromkeys(stored, Label.DETECT_ONLY)
        for line, label in sorted(lines.items()):
            findings.append(
                t.finding(
                    "t11.python-stored-html", path, line,
                    "Stored text is put into the page as real HTML. If a user typed "
                    "it, their script runs in other visitors' browsers.",
                    "Show it with a template ({{ text }} escapes by itself), or wrap it: "
                    "django.utils.html.escape(text), markupsafe.escape(text) or "
                    "html.escape(text).",
                    "CWE-79: Improper Neutralization of Input During Web Page Generation "
                    "(Cross-site Scripting)",
                    "A05:2025 Injection",
                    label,
                )
            )  # fmt: skip
    return findings
