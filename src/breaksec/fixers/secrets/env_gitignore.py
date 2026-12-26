"""Threat 13: add env files to the root .gitignore."""

from __future__ import annotations

import re
from collections.abc import Mapping

from breaksec.checks.secrets.env_files import (
    NOT_IGNORED,
    holds_secret,
    is_env_file,
    is_ignored,
    is_template,
    too_big,
)
from breaksec.models import Finding, Fix, Repo

RULES = (NOT_IGNORED,)


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _without_negations(files: Mapping[str, str]) -> dict[str, str]:
    """The .gitignore files as they would be without their `!` lines."""
    return {p: re.sub(r"(?m)^!.*", "", t) for p, t in files.items() if _name(p) == ".gitignore"}


def fix(repo: Repo, finding: Finding) -> Fix | None:
    files, tracked = repo.files, repo.tracked or frozenset()
    if ".gitignore" not in files and ".gitignore" in tracked:
        return None  # it exists but we could not read it, so we must not replace it
    old = files.get(".gitignore", "")

    # Templates that can be committed today must stay that way. If the owner ignores
    # one on purpose, we leave it ignored.
    templates = {".env.example", *filter(is_template, files)}
    hidden = {path for path in templates if is_ignored(files, path)}
    names = {_name(p) for p in templates} - {_name(p) for p in hidden}
    # Other characters could have a special meaning in a .gitignore, or even add a line.
    names = {name for name in names if re.fullmatch(r"[A-Za-z0-9._-]+", name)}

    exposed = {p for p in files if is_env_file(p) and not is_ignored(files, p)}
    globs = [".env", ".env.*"]
    # The less usual names get a line only if the repo uses them.
    secret_names = {_name(p) for p in exposed if holds_secret(files[p])}
    if any(name.startswith(".env-") for name in secret_names):
        globs.append(".env-*")
    if any(name.endswith(".env") and name != ".env" for name in secret_names):
        globs.append("*.env")

    # At the end of the file, because the last matching line wins.
    block = ["# Env files hold secrets", *globs, *(f"!{name}" for name in sorted(names))]
    newline = "\r\n" if "\r\n" in old else "\n"
    if old and not old.endswith("\n"):
        old += newline
    if old:
        old += newline
    new_text = old + "".join(line + newline for line in block)

    # Check the result. For example, a .gitignore in a subfolder can overrule the root one.
    after = repo.with_file(".gitignore", new_text).files
    if too_big(after) or not is_ignored(after, finding.path):
        return None
    if any(is_ignored(after, path) for path in templates - hidden):
        return None
    # Don't hide an env file that somebody may want in Git: one that a `!` line
    # re-includes, or one without secrets that is not in Git yet.
    no_negations = _without_negations(files)
    for path in exposed:
        wanted = is_ignored(no_negations, path)
        wanted = wanted or (path not in tracked and not holds_secret(files[path]))
        if wanted and is_ignored(after, path):
            return None
    return Fix(".gitignore", new_text, "Ignore env files, but not templates like .env.example.")
