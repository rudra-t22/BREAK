"""What a check in JavaScript proves about the visitors who come past it.

A `Pass` is enough if BREAK is sure. If not, an `Unsure` also says why, with the place in the code.
It is a number like a `Pass`, so both can be compared with `<` and `==`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import replace
from enum import IntEnum

from breaksec.doors._door import DOUBTS_LOGIN, Opens, Reason, Why


class Pass(IntEnum):
    """What the visitors who come past a check have in common."""

    ANYONE = 0
    WEAK = 1  # there is a check, but BREAK can't tell what it proves
    ACCOUNT = 2
    UNKNOWN = 3  # there is a "forbidden" for somebody, but BREAK can't tell for whom
    OWNER = 4  # it is their own order, note...
    MEMBER = 5  # somebody added them to this team, board...
    CERTAIN = 6  # they have a role, or know a secret of the server
    NOBODY = 7  # nobody can come past this line


class Unsure(int):
    """WEAK or UNKNOWN, with what BREAK does know."""

    why: tuple[Why, ...]  # the most important reason first
    account: bool  # surely an account, and maybe more
    otherwise: Proof | None  # there is a way in without a login. This is proven for all others
    forged: bool  # the login believes what the visitor sends, so later checks prove nothing

    def __new__(
        cls,
        level: int,
        why: Iterable[Why] = (),
        account: bool = False,
        otherwise: Proof | None = None,
        forged: bool = False,
    ) -> Unsure:
        new = super().__new__(cls, level)
        new.why, new.account, new.otherwise = _most_important(why), account, otherwise
        new.forged = forged
        return new


class Member(int):
    """MEMBER of a team that the caller names, and all names that the code has for this team"""

    team: frozenset[str]

    def __new__(cls, team: frozenset[str]) -> Member:
        new = super().__new__(cls, Pass.MEMBER)
        new.team = team
        return new


Proof = Pass | Unsure | Member
_DOUBT = (Pass.WEAK, Pass.UNKNOWN)
_MAX_REASONS = 3  # for one door. A hostile function could have thousands


def reasons(found: Proof) -> tuple[Why, ...]:
    return getattr(found, "why", ())


def others(found: Proof) -> Proof | None:
    """If there is a second way in: what is proven for all who don't use it"""
    return getattr(found, "otherwise", None)


def needs_account(found: Proof) -> bool:
    """Is it sure that nobody gets here without an account (or a role, or a key)?"""
    return getattr(found, "account", False) or found >= Pass.ACCOUNT and found not in _DOUBT


def member(team: frozenset[str] | None) -> Proof:
    return Pass.MEMBER if team is None else Member(team)


def for_team(
    found: Proof, change: Callable[[frozenset[str]], frozenset[str] | Pass | None]
) -> Proof:
    """The same proof, but with other names for the team (or None: it is always the same team)."""
    if isinstance(found, Member):
        new = change(found.team)
        return new if isinstance(new, Pass) else member(new)
    if isinstance(inner := others(found), Member):
        return way_in(for_team(inner, change), *_ways(found))
    return found


def because(found: Proof, why: Why) -> Proof:
    """If this is not sure and nobody has said why, this is why."""
    if found not in _DOUBT or reasons(found):
        return found
    return Unsure(found, [why], needs_account(found), others(found))


def at_most_weak(found: Proof, why: Why) -> Proof:
    """A check that may not work, for this reason"""
    if found <= Pass.WEAK:
        return because(found, why)
    return Unsure(Pass.WEAK, [why, *reasons(found)])


def forged(why: Why) -> Unsure:
    """The login reads a token and doesn't check it: anybody can write one, with any role."""
    return Unsure(Pass.WEAK, [why], forged=True)


def way_in(found: Proof, *ways: Why) -> Unsure:
    """The login proves `found`, but there are also ways in that ask for no login."""
    if inner := others(found):
        ways, found = (*ways, *_ways(found)), inner
    ways = tuple(dict.fromkeys(ways))
    shown = replace(ways[0], more=max(len(ways) - 1, ways[0].more))
    return Unsure(Pass.WEAK, [shown, *reasons(found)], otherwise=min(found, Pass.CERTAIN))


def both(*found: Proof) -> Proof:
    """Checks after each other: the strictest one counts. But a way in stays open: also a check for
    a role doesn't shut it, because a guest can have that role."""
    strictest = max(found, default=Pass.ANYONE)
    if strictest == Pass.NOBODY:
        return Pass.NOBODY
    if any(getattr(each, "forged", False) for each in found):
        return Unsure(Pass.WEAK, [w for each in found for w in reasons(each)], forged=True)
    if any(map(others, found)):
        ways = [way for each in found for way in _ways(each)]
        return way_in(both(*(others(each) or each for each in found)), *ways)
    if isinstance(strictest, Member):
        teams = [
            each.team if isinstance(each, Member) else None for each in found if each == strictest
        ]
        return member(None if None in teams else frozenset().union(*teams))
    if strictest not in _DOUBT:
        return strictest
    why = [w for each in found if each in _DOUBT for w in reasons(each)]
    doubt = any(w.reason in DOUBTS_LOGIN for w in why)
    return Unsure(strictest, why, any(map(needs_account, found)) and not doubt)


def either(*found: Proof) -> Proof:
    """Several ways to the same place: the easiest one counts."""
    easiest = min(found, default=Pass.ANYONE)
    if easiest == Pass.ANYONE:
        return Pass.ANYONE
    if any(map(others, found)):
        ways = [way for each in found for way in _ways(each)]
        return way_in(either(*(others(each) or each for each in found)), *ways)
    teams = [each.team for each in found if isinstance(each, Member)]
    if easiest == Pass.MEMBER and teams:  # a member of this team, or of that one
        return member(frozenset.intersection(*teams))
    if easiest not in _DOUBT:
        return easiest
    why = [w for each in found for w in reasons(each)]
    return Unsure(easiest, why, all(map(needs_account, found)))


def _ways(found: Proof) -> list[Why]:
    return [w for w in reasons(found) if w.reason is Reason.WAY_IN] if others(found) else []


def _most_important(why: Iterable[Why]) -> tuple[Why, ...]:
    """Each reason once. Those that doubt the login come first, so they are never cut off."""
    order = list(Reason)
    return tuple(sorted(dict.fromkeys(why), key=lambda w: order.index(w.reason))[:_MAX_REASONS])


_OPENS = {
    Pass.ANYONE: Opens.EVERYONE,
    Pass.WEAK: Opens.UNSURE,
    Pass.ACCOUNT: Opens.ACCOUNT,
    Pass.UNKNOWN: Opens.UNSURE,
    Pass.OWNER: Opens.ACCOUNT,
    Pass.MEMBER: Opens.CERTAIN,
    Pass.CERTAIN: Opens.CERTAIN,
}


def opens(found: Proof) -> Opens:
    return _OPENS[min(found, Pass.CERTAIN)]


def least(found: Proof) -> Opens:
    """What everybody needs who gets here, as far as that is sure"""
    if found in _DOUBT:
        return Opens.ACCOUNT if needs_account(found) else Opens.EVERYONE
    return opens(found)
