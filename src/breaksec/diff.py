"""Turn a fix into a unified diff that a person can read and `git apply` can use."""

from __future__ import annotations

import difflib

from breaksec.models import Repo


def unified_diff(repo: Repo, path: str, new_text: str) -> str:
    old = repo.files.get(path)
    lines = difflib.unified_diff(
        # Split only on \n. str.splitlines also splits on characters Git doesn't.
        _lines(old or ""),
        _lines(new_text),
        fromfile=f"a/{path}" if old is not None else "/dev/null",
        tofile=f"b/{path}",
    )
    out = []
    for line in lines:
        out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def _lines(text: str) -> list[str]:
    parts = text.split("\n")
    return [p + "\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
