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
        ordinary = _ORDINARY.search(self.name) or _SIGN_IN.search(self.name)
        # Everyone may add a contact message, but nobody should read or delete them all.
        if ordinary and (self.kind != "table" or self.name.startswith("add to ")):
            return ""
        if self.kind == "table" and self.opens is Opens.EVERYONE and self.does is Does.READS:
            return "reads what looks like private data" if _PRIVATE.search(self.name) else ""
        if self.opens is Opens.EVERYONE and writes:
            return f"{self.does} data without a login"
        if self.opens is Opens.ACCOUNT and not self.personal and self.does is not Does.SHOWS:
            # This finds a staff page with any name: why would every customer need it?
            return f"{self.does} data and never looks at who is asking"
        return ""


# Tables that rarely belong to everyone. Only the name tells, so it is only a hint to look.
_PRIVATE = re.compile(
    r"(?i)order|invoice|payment|booking|reservation|message|conversation|ticket|purchase|patient"
    r"|medical|prescription|appointment|transaction|journal|diar|customer|contact|address|payout"
    r"|salar|secret|token|invite|waitlist|subscriber|lead|application|submission"
)
# Doors that have to be open to everyone, although they store something.
_ORDINARY = re.compile(
    r"(?i)(?:^|[/\s_.-])(?:log_?-?(?:in|out)|sign_?-?(?:in|up|out)|register|auth|oauth|callback|session"
    r"|(?:forgot|reset)(?:_?-?password)?|join|verify(?:_?-?email)?|webhooks?|contact|newsletter|subscribe|waitlist"
    r"|health|csrf)(?:$|[/\s_.-])"
)
_SIGN_IN = re.compile(r"(?:[lL]og|[sS]ign)(?:In|Out|Up)(?![a-z])")  # signInAction
