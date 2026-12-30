"""One door into the app: a page, an address of the server, an action or a table."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


class Opens(StrEnum):
    """Who can go through."""

    EVERYONE = "everyone"
    ACCOUNT = "account"  # anyone who has an account
    CERTAIN = "certain"  # only people with a role, or only the app's own server
    UNSURE = "unsure"  # there is a check, but BREAK can't tell what it proves


class Does(StrEnum):
    """What happens behind the door. The worst thing counts."""

    SHOWS = "shows"  # nothing from the database, as far as BREAK can see
    READS = "reads"
    CHANGES = "changes"
    DELETES = "deletes"


@dataclass(frozen=True)
class Door:
    name: str  # what the owner knows it by: "/harbour-office", "POST /api/boats", "table boats"
    kind: str  # "page", "address", "action" or "table"
    opens: Opens
    does: Does
    path: str
    line: int
    personal: bool = False  # the code or rule uses who is asking, such as "only my own orders"

    @property
    def look(self) -> str:
        """Why the owner should look at this door, or "" if it is ordinary."""
        writes = self.does in (Does.CHANGES, Does.DELETES)
        if _ORDINARY.search(self.name) or _SIGN_IN.search(self.name):
            return ""
        if self.opens is Opens.EVERYONE and writes:
            return f"{self.does} data without a login"
        if self.opens is Opens.ACCOUNT and not self.personal and self.does is not Does.SHOWS:
            # This finds a staff page with any name: why would every customer need it?
            return f"{self.does} data and never looks at who is asking"
        return ""


# Doors that have to be open to everyone, although they store something.
_ORDINARY = re.compile(
    r"(?i)(?:^|[/\s_.-])(?:log_?-?(?:in|out)|sign_?-?(?:in|up|out)|register|auth|oauth|callback|session"
    r"|(?:forgot|reset)_?-?password|verify(?:_?-?email)?|webhooks?|contact|newsletter|subscribe|waitlist"
    r"|health|csrf)(?:$|[/\s_.-])"
)
_SIGN_IN = re.compile(r"(?:[lL]og|[sS]ign)(?:In|Out|Up)(?![a-z])")  # signInAction
