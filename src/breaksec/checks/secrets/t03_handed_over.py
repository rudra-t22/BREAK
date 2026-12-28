"""Threat 3: server code that hands a secret to the browser.

1. `<Chat apiKey={process.env.OPENAI_API_KEY} />`, where Chat is a client component. Next.js
   sends the props of client components to the browser inside the page.
2. `Response.json({ key: process.env.OPENAI_API_KEY })`: anyone who calls the route gets it.

Only these direct forms. A secret that first goes through a variable is not followed.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from posixpath import dirname, join, normpath

from breaksec.checks.secrets.t03_browser_secrets import (
    PUBLIC_PREFIXES,
    finding,
    is_secret_name,
    without_comment,
)
from breaksec.models import Finding, Repo
from breaksec.safety import CODE_SUFFIXES

AS_PROP = "breaksec.t03.secret-passed-to-client-component"
IN_RESPONSE = "breaksec.t03.secret-in-response"

# `!`, `as string` and `?? ""` may follow the name. Brackets, && and === may not, because
# then the prop is probably not the secret itself: {process.env.KEY === undefined}.
_PROP = re.compile(r"=\{\s{0,9}process\.env\.(\w{1,100})\b[^{}():&=]{0,30}\}", re.ASCII)
_RESPONSE = re.compile(
    r"Response\.json\(\s{0,99}\{[^{}()]{0,500}:\s{0,9}process\.env\.(\w{1,100})\b!?\s{0,99}[,}]",
    re.ASCII,
)
_TAG = re.compile(r"<([A-Z]\w{0,100})", re.ASCII)
_IMPORT = re.compile(r"\bimport\s([^;\"']{1,500}?)\sfrom\s{1,9}[\"']([^\"'\n]{1,300})[\"']")
_ENDINGS = ("", ".tsx", ".jsx", ".ts", ".js", "/index.tsx", "/index.jsx", "/index.ts", "/index.js")


def _is_client(text: str) -> bool:
    # "use client" has to come before any code, so only the first lines matter.
    top = [line.strip().rstrip(";") for line in text.removeprefix("\ufeff").split("\n", 20)[:20]]
    return '"use client"' in top or "'use client'" in top


def _client_components(repo: Repo, path: str) -> set[str]:
    """Names that this file imports from "use client" files in the repo."""
    names = set()
    for match in _IMPORT.finditer(repo.files[path]):
        source = match[2]
        if source.startswith("."):
            bases = [normpath(join(dirname(path), source))]
        elif source.startswith("@/"):
            # Usually the project folder or its src/. This file is somewhere below that.
            folders = PurePosixPath(path).parents
            bases = [(folder / source.removeprefix("@/")).as_posix() for folder in folders]
        else:
            continue  # an npm package
        files = [base + ending for base in bases for ending in _ENDINGS]
        if any(_is_client(repo.files[file]) for file in files if file in repo.files):
            names |= set(re.findall(r"\w+", match[1]))
    return names


def _check_file(repo: Repo, path: str, text: str) -> list[Finding]:
    # Without comments, but with the same line numbers.
    code = "\n".join(map(without_comment, text.split("\n")))
    found = {}  # by line, so that one line is reported once
    for match in _RESPONSE.finditer(code):
        if is_secret_name(match[1]):
            line = code.count("\n", 0, match.start(1)) + 1
            message = "This sends a secret to whoever calls this route, including any browser."
            found[line] = finding(IN_RESPONSE, path, line, message)
    # In a client file the secret is undefined, so there is nothing to pass on.
    if not _PROP.search(code) or _is_client(text):
        return list(found.values())
    components = _client_components(repo, path)
    for match in _PROP.finditer(code):
        # Names with a public prefix are reported by the other check.
        if not is_secret_name(match[1]) or match[1].startswith(tuple(PUBLIC_PREFIXES)):
            continue
        # The prop belongs to the nearest tag before it.
        start = code.rfind("<", max(match.start() - 2000, 0), match.start())
        tag = _TAG.match(code, start) if start >= 0 else None
        if tag and tag[1] in components:
            line = code.count("\n", 0, match.start(1)) + 1
            message = (
                'This gives a secret to a "use client" component. Next.js sends the props of '
                "such a component to the browser, so every visitor of the page can read it."
            )
            found[line] = finding(AS_PROP, path, line, message)
    return list(found.values())


def check(repo: Repo) -> list[Finding]:
    findings = []
    for path, text in repo.files.items():
        if PurePosixPath(path).suffix.lower() in CODE_SUFFIXES:
            findings += _check_file(repo, path, text)
    return findings
