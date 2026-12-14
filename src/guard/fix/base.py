"""What every fixer looks like."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from typing import Protocol

from guard.models import Finding


class Fixer(Protocol):
    name: str

    def apply(self, source: str, finding: Finding) -> str | None:
        """Return the repaired source, or None if this case can't be fixed safely.

        Fixers are pure functions over strings: they never touch the disk.
        Returning None ("I won't guess") is always allowed and always better
        than a fix that changes what the program means.
        """
        ...


@dataclass(frozen=True)
class Patch:
    finding: Finding
    before: str
    after: str

    def diff(self) -> str:
        name = str(self.finding.path).replace("\\", "/")
        return "".join(
            difflib.unified_diff(
                self.before.splitlines(keepends=True),
                self.after.splitlines(keepends=True),
                fromfile=f"a/{name}",
                tofile=f"b/{name}",
            )
        )
