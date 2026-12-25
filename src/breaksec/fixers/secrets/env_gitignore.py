"""Threat 13: add env files to the root .gitignore."""

from __future__ import annotations

import re

from breaksec.checks.secrets.env_files import NOT_IGNORED, is_ignored, is_template
from breaksec.models import Finding, Fix, Repo

RULES = (NOT_IGNORED,)


def fix(repo: Repo, finding: Finding) -> Fix | None:
    if ".gitignore" not in repo.files and ".gitignore" in (repo.tracked or ()):
        return None  # it exists but we could not read it, so we must not replace it
    old = repo.files.get(".gitignore", "")

    # Templates that can be committed today must stay that way. If the owner ignores
    # one on purpose, we leave it ignored.
    templates = {".env.example", *filter(is_template, repo.files)}
    hidden = {path for path in templates if is_ignored(repo.files, path)}
    names = {p.rsplit("/", 1)[-1] for p in templates} - {p.rsplit("/", 1)[-1] for p in hidden}
    # Other characters could have a special meaning in a .gitignore, or even add a line.
    names = {name for name in names if re.fullmatch(r"[A-Za-z0-9._-]+", name)}

    # At the end of the file, because the last matching line wins.
    block = ["# Env files hold secrets", ".env", ".env.*", *(f"!{name}" for name in sorted(names))]
    newline = "\r\n" if "\r\n" in old else "\n"
    if old and not old.endswith("\n"):
        old += newline
    if old:
        old += newline
    new_text = old + "".join(line + newline for line in block)

    # Check the result. For example, a .gitignore in a subfolder can overrule the root one.
    after = repo.with_file(".gitignore", new_text).files
    if not is_ignored(after, finding.path):
        return None
    if any(is_ignored(after, path) for path in templates - hidden):
        return None
    return Fix(".gitignore", new_text, "Ignore env files, but not templates like .env.example.")
