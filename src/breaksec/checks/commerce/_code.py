"""Small helpers shared by the checks for threats 6 and 7."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Text comes first, so that the "//" in "https://..." is not taken for a comment. An open
# quote or comment runs to the end; nothing is read twice, so a hostile file stays fast.
# A "/*" right after a letter, "\" or "[" is no comment: image/* or .replace(/\/*$/, "").
_TEXT_OR_COMMENT = re.compile(
    r"""(?P<text> "(?:\\.|[^"\\\n])*+"? | '(?:\\.|[^'\\\n])*+'? | `(?:\\.|[^`\\])*+`? )
    | //[^\n]* | (?<![\w\\\[])/\*(?: .*?\*/ | .* )""",
    re.VERBOSE | re.DOTALL,
)
_IMPORT = re.compile(r"""\bfrom\s{0,9}["']([^"'\n]{1,300})["']""")


def without_comments(text: str) -> str:
    """The code with its comments blanked out. All positions stay the same."""
    return _TEXT_OR_COMMENT.sub(lambda m: m[0] if m["text"] else re.sub(r"[^\n]", " ", m[0]), text)


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def code_files_by_name(repo: Repo) -> dict[str, list[str]]:
    """The name that an import uses -> the files it could mean: "pay" -> ["lib/pay.ts"]."""
    files: dict[str, list[str]] = {}
    for path in repo.files:
        file = PurePosixPath(path)
        if file.suffix.lower() in CODE_SUFFIXES:
            name = file.parent.name if file.stem == "index" else file.stem
            files.setdefault(name, []).append(path)
    return files


def imported_names(code: str) -> set[str]:
    """The last part of each import: "pay" for `from "@/lib/pay"`."""
    return {PurePosixPath(target).name for target in _IMPORT.findall(code)}
