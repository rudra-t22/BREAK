"""What the code has proven about the visitor at some place."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from breaksec.doors._door import DOUBTS_LOGIN, Opens, Reason, Why


@dataclass(frozen=True)
class Gate:
    opens: Opens = Opens.EVERYONE
    personal: bool = False  # it compared the visitor with the owner of something
    asked: frozenset[int] = field(default=frozenset(), compare=False)  # which `if` asked for a role
    # Only if `opens` is UNSURE:
    account: bool = field(default=False, compare=False)  # surely an account, and maybe more
    why: tuple[Why, ...] = field(default=(), compare=False)
    # The login also has a way in for guests. This is what is proven for all others.
    otherwise: Gate | None = None


OPEN = Gate()
LOGIN = Gate(Opens.ACCOUNT)
PERSONAL = Gate(Opens.ACCOUNT, True)
CERTAIN = Gate(Opens.CERTAIN)
UNSURE = Gate(Opens.UNSURE)
_AFTER_EACH_OTHER = [Opens.EVERYONE, Opens.ACCOUNT, Opens.UNSURE, Opens.CERTAIN]
_WAYS = [Opens.EVERYONE, Opens.UNSURE, Opens.ACCOUNT, Opens.CERTAIN]
_MAX_REASONS = 3  # for one door. A hostile function could have thousands


def needs_account(gate: Gate) -> bool:
    """Is it sure that nobody gets here without an account (or a role, or a key)?"""
    return gate.opens in (Opens.ACCOUNT, Opens.CERTAIN) or gate.account


def because(gate: Gate, reason: Reason, path: str, line: int, name: str = "") -> Gate:
    """If this is not sure and nobody has said why, this is why."""
    if gate.otherwise:
        others = because(gate.otherwise, reason, path, line, name)
        return replace(gate, otherwise=others, why=_most_important([*gate.why, *others.why]))
    if gate.opens is not Opens.UNSURE or gate.why:
        return gate
    return replace(gate, why=(Why(reason, path, line, name),))


def unsure(reason: Reason, path: str, node: ast.AST, name: str = "") -> Gate:
    """Not sure, because of this piece of code"""
    return because(UNSURE, reason, path, getattr(node, "lineno", 1), name)


def least(gate: Gate) -> Opens:
    """What everybody needs who gets here, as far as that is sure"""
    if gate.opens is Opens.UNSURE:
        return Opens.ACCOUNT if gate.account else Opens.EVERYONE
    return gate.opens


def with_way_in(gate: Gate, why: Why) -> Gate:
    """The login proves `gate`, but it also has a way in that asks for no login."""
    return Gate(Opens.UNSURE, why=_most_important([why, *gate.why]), otherwise=gate)


def for_accounts(gate: Gate) -> Gate:
    """This asks for a role that every account has, so it asks for no more than an account."""
    if gate.otherwise:
        return replace(gate, otherwise=for_accounts(gate.otherwise))
    return LOGIN if gate.opens is Opens.CERTAIN else gate


def both(*gates: Gate) -> Gate:
    """Two checks after each other: the stricter one counts. A login and a check that we don't
    understand give UNSURE, because the second one may ask for more."""
    opens = max((g.opens for g in gates), key=_AFTER_EACH_OTHER.index, default=Opens.EVERYONE)
    asked = frozenset().union(*(g.asked for g in gates))
    result = Gate(opens, any(g.personal for g in gates), asked)
    if any(g.otherwise for g in gates):
        # Also a check for a role doesn't shut the way in for guests: a guest can have that role.
        return _with_ways_in(result, gates, both(*(g.otherwise or g for g in gates)))
    if opens is not Opens.UNSURE:
        return result
    why = _most_important(w for g in gates for w in g.why)
    doubt = any(w.reason in DOUBTS_LOGIN for w in why)
    return replace(result, account=any(map(needs_account, gates)) and not doubt, why=why)


def either(gates: Iterable[Gate]) -> Gate:
    """Two ways to the same place: the easier one counts."""
    gates = list(gates)
    if not gates:
        return OPEN
    opens = min((g.opens for g in gates), key=_WAYS.index)
    # "the owner or an admin" is still about who is asking
    personal = all(g.personal or g.opens is Opens.CERTAIN for g in gates)
    asked = frozenset.intersection(*(g.asked for g in gates))
    if opens is Opens.CERTAIN and not asked and all(g.asked for g in gates):
        opens = Opens.UNSURE  # one way for buyers and one for sellers: that may be everybody
    result = Gate(opens, personal and any(g.personal for g in gates), asked)
    if opens is not Opens.UNSURE:
        return result
    if any(g.otherwise for g in gates):
        return _with_ways_in(result, gates, either(g.otherwise or g for g in gates))
    why = _most_important(w for g in gates for w in g.why)
    return replace(result, account=all(map(needs_account, gates)), why=why)


def _with_ways_in(result: Gate, gates: Iterable[Gate], otherwise: Gate) -> Gate:
    ways = [w for g in gates if g.otherwise for w in g.why if w.reason is Reason.WAY_IN]
    why = _most_important([*ways, *otherwise.why])
    return replace(result, opens=Opens.UNSURE, why=why, otherwise=otherwise)


def _most_important(why: Iterable[Why]) -> tuple[Why, ...]:
    """Each reason once. Those that doubt the login come first, so they are never cut off."""
    order = list(Reason)
    return tuple(sorted(dict.fromkeys(why), key=lambda w: order.index(w.reason))[:_MAX_REASONS])
