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
    UNSURE = "unsure"  # there is a check, but BREAK can't tell what it proves. See Door.why


class Does(StrEnum):
    """What happens behind the door. The worst thing counts."""

    SHOWS = "shows"  # nothing from the database, as far as BREAK can see
    READS = "reads"
    CHANGES = "changes"
    DELETES = "deletes"


class Reason(StrEnum):
    """Why BREAK is not sure. The first ones are the most important: they doubt the login itself.
    report.py has the sentence for each."""

    WAY_IN = "way-in"  # the login has a second way in: for guests, or for development
    LOGIN = "login-unclear"  # BREAK can't follow how the login finds the visitor
    UNCHECKED = "token-unclear"  # a token is read, and maybe not checked
    TOO_MUCH = "too-much-code"
    MISSING = "code-not-found"
    LINK = "secret-link"  # an invitation or a signed link, and no login
    PERMISSION = "permission-unclear"  # it asks something about the visitor
    STATE = "other-answer"  # some accounts get "409 conflict" instead of "not allowed"
    ROLES = "different-roles"  # one way in for buyers and one for sellers
    ADDRESS = "depends-on-address"
    ELSEWHERE = "maybe-not-used"  # a check of an app that this door may not belong to
    SETTINGS = "settings-decide"
    MENU = "menu-decides"
    LIBRARY = "ready-made"  # the door itself is code of a package
    CHECK = "check-unclear"


# With one of these, even "you need an account" would be a guess.
DOUBTS_LOGIN = {Reason.WAY_IN, Reason.LOGIN, Reason.UNCHECKED}


@dataclass(frozen=True)
class Why:
    """One reason, and the place of the code that BREAK could not judge."""

    reason: Reason
    path: str
    line: int
    name: str = ""  # the function, if it has a name. Text from the repo, so clean it first
    more: int = 0  # for WAY_IN: how many other such ways the same function has


@dataclass(frozen=True)
class Door:
    name: str  # what the owner knows it by: "/harbour-office", "POST /api/boats", "table boats"
    kind: str  # "page", "address", "action" or "table"
    opens: Opens
    does: Does
    path: str
    line: int
    personal: bool = False  # the code or rule uses who is asking, such as "only my own orders"
    # Only for doors that are UNSURE. Without them, the door is just "not sure".
    at_least: Opens | None = None  # ACCOUNT: surely an account. EVERYONE: nothing is proven
    why: tuple[Why, ...] = ()  # the most important one first
    otherwise: Opens | None = None  # with Reason.WAY_IN: what all others need at least

    @property
    def other_reasons(self) -> tuple[Why, ...]:
        """Why BREAK is not sure, apart from a second way in"""
        return tuple(why for why in self.why if why.reason is not Reason.WAY_IN)

    @property
    def usually(self) -> Opens:
        """Who can go through, if nobody uses the second way in. UNSURE if that is not known."""
        sure = self.otherwise in (Opens.ACCOUNT, Opens.CERTAIN) and not self.other_reasons
        return self.otherwise if sure else self.opens

    @property
    def is_ordinary(self) -> bool:
        """Does the name say that it is for everyone, such as a login or a contact form?"""
        return bool(_ORDINARY.search(self.name) or _SIGN_IN.search(self.name))

    @property
    def look(self) -> str:
        """Why the owner should look at this door, or "" if it is ordinary."""
        writes = self.does in (Does.CHANGES, Does.DELETES)
        # Everyone may add a contact message, but nobody should read or delete them all.
        if self.is_ordinary and (self.kind != "table" or self.name.startswith("add to ")):
            return ""
        if self.kind == "table" and self.opens is Opens.EVERYONE and self.does is Does.READS:
            return "reads what looks like private data" if _PRIVATE.search(self.name) else ""
        if self.opens is Opens.EVERYONE and writes:
            return f"{self.does} data without a login"
        if self.usually is Opens.ACCOUNT and not self.personal and self.does is not Does.SHOWS:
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
