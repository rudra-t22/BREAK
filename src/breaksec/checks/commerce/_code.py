"""Small helpers shared by the checks for threats 6 and 7."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Text comes first, so that the "//" in "https://..." is not taken for a comment. An open
# quote or comment runs to the end; nothing is read twice, so a hostile file stays fast.
_TEXT_OR_COMMENT = re.compile(
    r"""(?P<text> "(?:\\.|[^"\\\n])*+"? | '(?:\\.|[^'\\\n])*+'? | `(?:\\.|[^`\\])*+`? )
    | //[^\n]* | /\*(?: .*?\*/ | .* )""",
    re.VERBOSE | re.DOTALL,
)
_IMPORT = re.compile(r"""\bfrom\s{0,9}["']([^"'\n]{1,300})["']""")


def without_comments(text: str) -> str:
    """The code with its comments blanked out. All positions stay the same."""
    return _TEXT_OR_COMMENT.sub(lambda m: m[0] if m["text"] else re.sub(r"[^\n]", " ", m[0]), text)


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def imported_files(repo: Repo, code: str) -> list[str]:
    """The files that `code` imports, matched by name only: "@/lib/pay" is any pay.ts."""
    names = {PurePosixPath(target).name for target in _IMPORT.findall(code)}
    return [
        path
        for path in repo.files
        if (file := PurePosixPath(path)).suffix.lower() in CODE_SUFFIXES
        and (file.parent.name if file.stem == "index" else file.stem) in names
    ]
