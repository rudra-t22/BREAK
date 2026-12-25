"""Threat 9: replace Math.random() with randomInt from node:crypto.

Only one shape is rewritten: Math.floor() around Math.random() with literal numbers,
because then we know the new code gives exactly the same range of numbers.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from breaksec.models import Finding, Fix, Repo
from breaksec.safety import CODE_SUFFIXES

RULES = ("breaksec.t09.math-random-code",)

# People often write 100000 + Math.random() * 899999 for a 6-digit code. With a smaller
# range the code is too short, and a longer one changes what users see: a person decides.
SMALLEST_RANGE = 899_999

_NUMBER = r"(?:0|[1-9]\d*(?:_\d+)*(?:e\d)?)"  # 0, 900000, 900_000 or 9e5
_SHAPE = re.compile(
    rf"""(?<![\w$.]) Math\.floor\( \s*
    (?: (?P<min_before>{_NUMBER}) \s*\+\s* )?
    Math\.random\(\) \s*\*\s*
    (?: (?P<range>{_NUMBER})
      | \(\s* (?P<high>{_NUMBER}) \s*-\s* (?P<low>{_NUMBER}) (?P<plus_one>\s*\+\s*1)? \s*\) )
    (?: \s*\+\s* (?P<min_after>{_NUMBER}) )?
    \s* \)""",
    re.VERBOSE,
)

_IMPORT = re.compile(
    r"""^import\s*\{[^{}]*\brandomInt\b(?!\s+as\b)[^{}]*\}\s*from\s*["'](?:node:)?crypto["']""",
    re.MULTILINE,
)
_IS_MODULE = re.compile(r"""^(?:import\s*[\w{*"']|export\s)""", re.MULTILINE)
# What may stand above the first import: "#!", comments and directives like "use server".
_FILE_START = re.compile(
    r"""\ufeff?(?:#![^\n]*)?(?:\s+|//[^\n]*|/\*.*?\*/|(["'])use [\w ]+\1\s*;?)*""", re.DOTALL
)

_USE_CLIENT = re.compile(r"""["']use client["']""")
_USE_SERVER = re.compile(r"""^["']use server["']""", re.MULTILINE)
_EDGE = re.compile(r"""\bruntime\s*[:=]\s*["'](?:experimental-)?edge["']""")
_PAGES_ROUTER = re.compile(r"(?:^|/)pages/(?!api/)")
_IMPORTED = re.compile(r"""\b(?:from|import|require)\s*(?:\(\s*)?["']([^"'\n]+)["']""")


def fix(repo: Repo, finding: Finding) -> Fix | None:
    text = repo.files[finding.path]
    shapes = _SHAPE.finditer(text)
    shape = next((m for m in shapes if m.start() <= finding.start < m.end()), None)
    if shape is None or not _runs_on_node(repo, finding.path):
        return None
    new_call = _random_int(shape)
    new_import = _import_line(text, finding.path)
    if new_call is None or new_import is None:
        return None
    top = _FILE_START.match(text).end()
    new_text = text[:top] + new_import + text[top : shape.start()] + new_call + text[shape.end() :]
    return Fix(finding.path, new_text, "Use randomInt from node:crypto instead of Math.random().")


def _random_int(shape: re.Match[str]) -> str | None:
    """The randomInt call that gives the same range of numbers, or None."""

    def number(group: str) -> int:
        return int(float((shape[group] or "0").replace("_", "")))

    low = number("min_before") + number("min_after")
    if shape["range"]:
        size = number("range")
    else:
        size = number("high") - number("low") + (1 if shape["plus_one"] else 0)
    # Node refuses ranges of 2**48 or more, and JavaScript is exact only below 2**53.
    if not SMALLEST_RANGE <= size < 2**48 or low + size >= 2**53:
        return None
    return f"randomInt({low}, {low + size})"  # the upper limit is exclusive


def _import_line(text: str, path: str) -> str | None:
    """The import to add, "" if it is there already, or None if it could break the file."""
    if path.endswith((".cjs", ".cts")) or not _IS_MODULE.search(text):
        return None  # a CommonJS file can't use import
    existing = _IMPORT.search(text)
    if existing:
        rest = text[: existing.start()] + text[existing.end() :]
        commented_out = text.rfind("/*", 0, existing.start()) > text.rfind(
            "*/", 0, existing.start()
        )
        # Apart from plain calls, any other randomInt may be a second thing with that name.
        clash = re.search(r"\bfunction\s+randomInt\b|(?<![\w$.])randomInt\b(?!\s*\()", rest)
        return None if commented_out or clash else ""
    if re.search(r"(?<![\w$.])randomInt\b", text):
        return None  # the name is taken
    start = _FILE_START.match(text)[0]
    if "@ts-" in start or "eslint-disable-next-line" in start:
        return None  # such a comment is about the line below it, so nothing may come between
    newline = "\r\n" if "\r\n" in text else "\n"
    return f'import {{ randomInt }} from "node:crypto";{newline}'


def _runs_on_node(repo: Repo, path: str) -> bool:
    """node:crypto does not exist in the browser or in Next.js's "edge" runtime."""
    packages = [t for p, t in repo.files.items() if PurePosixPath(p).name == "package.json"]
    if packages and not any('"next"' in t for t in packages):
        return False  # we only know which files reach the browser in Next.js apps
    code = {p: t for p, t in repo.files.items() if PurePosixPath(p).suffix in CODE_SUFFIXES}
    browser, edge = set(), set()
    for p, text in code.items():
        name = PurePosixPath(p).stem
        if _USE_CLIENT.search(text) or _PAGES_ROUTER.search(p) or name == "instrumentation-client":
            browser.add(p)
        if _EDGE.search(text):
            # A layout's runtime also applies to every route below it.
            folder = p.rpartition("/")[0]
            edge |= {q for q in code if q == p or (name == "layout" and q.startswith(folder))}
        if name == "middleware":
            edge.add(p)
    # The browser calls "use server" files over the network instead of loading them.
    server = {p for p, t in code.items() if _USE_SERVER.search(_FILE_START.match(t)[0])}
    return path not in _with_imports(code, browser, stop=server) | _with_imports(code, edge, set())


def _with_imports(code: dict[str, str], start: set[str], stop: set[str]) -> set[str]:
    """The start files plus everything they import, directly or through other files.

    Imports are matched by file name only. That can include too many files, which is
    the safe mistake here: we then give advice instead of a patch.
    """
    by_name: dict[str, set[str]] = {}
    for p in code:
        file = PurePosixPath(p)
        by_name.setdefault(file.stem, set()).add(p)
        if file.stem == "index":  # "./auth" can mean auth/index.ts
            by_name.setdefault(file.parent.name, set()).add(p)
    reached, todo = set(start), list(start)
    while todo:
        for target in _IMPORTED.findall(code[todo.pop()]):
            last = PurePosixPath(target).name
            if PurePosixPath(last).suffix in CODE_SUFFIXES:
                last = PurePosixPath(last).stem
            name = "index" if last in {"", ".", ".."} else last
            new = by_name.get(name, set()) - reached - stop
            reached |= new
            todo += new
    return reached
