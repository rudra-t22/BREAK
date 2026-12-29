"""Threat 11 in Vue, Svelte, Astro, EJS and Python templates: text that a page shows as HTML.

These frameworks have one special word each for "don't escape this", so a search for that word
is enough. The code inside <script> is checked by the Semgrep rules.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from breaksec.app_code import test_files
from breaksec.models import Finding, Label, Repo

# File ending -> how a page of that kind puts a value into the page as HTML
_AS_HTML = {
    ".vue": re.compile(r"\bv-html\s{0,9}=\s{0,9}[\"']([^\"'\n]{1,300})"),
    ".svelte": re.compile(r"\{@html\s{1,9}([^}\n]{1,300})\}"),
    ".astro": re.compile(r"\bset:html\s{0,9}=\s{0,9}\{([^}\n]{1,300})\}"),
    ".html": re.compile(r"\{\{\s{0,9}([^}\n]{1,300}?)\s{0,9}\|\s{0,9}safe\s{0,9}(?:\||\}\})"),
    # Express views. include(...) shows another page of the app.
    ".ejs": re.compile(r"<%-(?!\s{0,9}(?:include|body|content|layout)\b)([^%\n]{1,300})%>"),
}
# Cleaned first, a fixed text, a constant, or made by the site itself
_FINE = re.compile(
    r"(?i)sanitize|purify|escape|xss\(|^\s{0,9}[\"'`][^$]{0,300}$|json|schema|icon|svg|csrf|form\b"
    r"|(?-i:^[A-Z][A-Z0-9_]{1,60}$)|i18n|\$t\(|^t\("
)


def check(repo: Repo) -> list[Finding]:
    findings, tests = [], test_files(repo)
    for path, text in repo.files.items():
        pattern = _AS_HTML.get(PurePosixPath(path).suffix.lower())
        if not pattern or path in tests:
            continue
        for number, line in enumerate(text.split("\n"), 1):
            if any(not _FINE.search(match[1]) for match in pattern.finditer(line)):
                findings.append(_finding(path, number))
    return findings


def _finding(path: str, line: int) -> Finding:
    return Finding(
        rule_id="breaksec.t11.page-shows-html",
        path=path,
        line=line,
        message=(
            "This puts a value into the page as HTML. If any part of it comes from a user, such "
            "as a name or a comment, that user can run code in the browsers of your visitors."
        ),
        guidance=(
            "Show it as text instead: {{ value }} in Vue and in Python templates (without "
            "|safe), {value} in Svelte and Astro, and <%= value %> in EJS. If it has to be HTML, "
            "clean it first, for example with DOMPurify. You can ignore this if only you write "
            "this text."
        ),
        label=Label.MANUAL_CHECK,
        cwe="CWE-79: Cross-site Scripting",
        owasp="A05:2025 Injection",
    )
