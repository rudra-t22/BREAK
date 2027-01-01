"""What the code has proven about the visitor at some place."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from breaksec.doors._door import DOUBTS_LOGIN, Opens, Reason, Why


@dataclass(frozen=True)
class Setting:
    """This is only open because of a setting: `if settings.demo: return guest`"""

    why: Why  # the place
    on: bool  # is it open if the setting is on, or if it is off?
    guest: bool = False  # it makes a guest up, who also passes a later `if user is None`
    question: Why | None = None  # the `if`, when `why` has moved to a `return` below it

    def opposite(self, other: Setting) -> bool:
        """One is for "on" and one for "off", of the same `if`: together that is everybody."""
        same = (self.question or self.why) == (other.question or other.why)
        return same and self.on is not other.on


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
    setting: Setting | None = field(default=None, compare=False)
    # With `otherwise`: a login that is asked for later still stops those who come this way.
    stops_later: bool = field(default=False, compare=False)
    # A member of a group: what the caller sent to name it, and what is proven if the thing behind
    # the door has nothing to do with that group. See _python_ties.py.
    named: frozenset[frozenset[str]] = field(default=frozenset(), compare=False)
    loose: Gate | None = field(default=None, compare=False)
    tied: frozenset[frozenset[str]] = field(default=frozenset(), compare=False)  # these are equal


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


def is_open(gate: Gate) -> bool:
    """Nothing says that this is somebody with an account. If BREAK only can't follow how the
    token is checked, that is another warning."""
    if gate.opens is not Opens.UNSURE:
        return gate.opens is Opens.EVERYONE
    token = any(why.reason in (*DOUBTS_LOGIN, Reason.LINK) for why in gate.why)
    return not gate.account and not token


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
    if gate.otherwise:
        return replace(gate, why=_most_important([why, *gate.why]))
    return Gate(Opens.UNSURE, why=_most_important([why, *gate.why]), otherwise=gate)


def for_accounts(gate: Gate) -> Gate:
    """This asks for a role that every account has, so it asks for no more than an account."""
    if gate.otherwise:
        return replace(gate, otherwise=for_accounts(gate.otherwise))
    return LOGIN if gate.opens is Opens.CERTAIN else gate


def loosen(gate: Gate) -> Gate:
    """The group in the check is another one than that of the thing behind the door."""
    gate = gate.loose if gate.named and gate.loose else gate
    return replace(gate, otherwise=loosen(gate.otherwise)) if gate.otherwise else gate


def _with_names(result: Gate, gates: tuple[Gate, ...], how: Callable) -> Gate:
    named = frozenset().union(*(g.named for g in gates))
    if not named:
        return result
    return replace(result, named=named, loose=how(tuple(g.loose or g for g in gates)))


def both(*gates: Gate) -> Gate:
    """Two checks after each other: the stricter one counts. A login and a check that we don't
    understand give UNSURE, because the second one may ask for more."""
    if all(gate is OPEN for gate in gates):  # most of the time, so this saves a second
        return OPEN
    result = _with_names(_both(gates), gates, _both)
    tied = frozenset().union(*(g.tied for g in gates))
    return replace(result, tied=tied) if tied else result


def _both(gates: tuple[Gate, ...]) -> Gate:
    if any(needs_account(g) and not g.otherwise for g in gates):
        gates = tuple(g.otherwise if g.stops_later else g for g in gates)
    opens = max((g.opens for g in gates), key=_AFTER_EACH_OTHER.index, default=Opens.EVERYONE)
    asked = frozenset().union(*(g.asked for g in gates))
    result = Gate(opens, any(g.personal for g in gates), asked)
    if any(g.otherwise for g in gates):
        # Also a check for a role doesn't shut the way in for guests: a guest can have that role.
        return _with_ways_in(result, gates, both(*(g.otherwise or g for g in gates)))
    if opens is Opens.EVERYONE:
        return replace(result, setting=next((g.setting for g in gates if g.setting), None))
    if opens is not Opens.UNSURE:
        return result
    why = _most_important(w for g in gates for w in g.why)
    doubt = any(w.reason in DOUBTS_LOGIN for w in why)
    result = replace(result, account=any(map(needs_account, gates)) and not doubt, why=why)
    if not is_open(result):
        return result
    return replace(result, setting=next((g.setting for g in gates if g.setting), None))


def either(gates: Iterable[Gate]) -> Gate:
    """Two ways to the same place: the easier one counts."""
    gates = tuple(gates)
    if not gates:
        return OPEN
    result = _with_names(_either(gates), gates, _either)
    tied = frozenset.intersection(*(g.tied for g in gates))
    return replace(result, tied=tied) if tied else result


def _either(gates: tuple[Gate, ...]) -> Gate:
    opens = min((g.opens for g in gates), key=_WAYS.index)
    shared = None
    if opens is Opens.EVERYONE:
        given = {g.setting for g in gates if g.setting}
        if any(a.opposite(b) for a in given for b in given):
            return OPEN
        settings = list(dict.fromkeys(g.setting for g in gates if g.opens is opens))
        others = [g for g in gates if g.opens is not opens]
        # A way in that also looks at the address says nothing about the login of the others.
        logins = [g for g in others if not (g.setting and is_open(g))]
        others = logins if any(needs_account(g) or g.otherwise for g in logins) else others
        if others and None not in settings:  # `if not user and not settings.demo: abort(401)`
            places = list(dict.fromkeys(s.why for s in settings))
            gate = with_way_in(either(others), replace(places[0], more=len(places) - 1))
            stops = not any(s.guest for s in settings)
            stops = stops and all(g.stops_later for g in others if g.otherwise)
            return replace(gate, stops_later=stops)
        shared = settings[0] if len(settings) == 1 else None
    # "the owner or an admin" is still about who is asking
    personal = all(g.personal or g.opens is Opens.CERTAIN for g in gates)
    asked = frozenset.intersection(*(g.asked for g in gates))
    if opens is Opens.CERTAIN and not asked and all(g.asked for g in gates):
        opens = Opens.UNSURE  # one way for buyers and one for sellers: that may be everybody
    result = Gate(opens, personal and any(g.personal for g in gates), asked)
    if opens is not Opens.UNSURE:
        return replace(result, setting=shared)
    if any(g.otherwise for g in gates):
        return _with_ways_in(result, gates, either(g.otherwise or g for g in gates))
    why = _most_important(w for g in gates for w in g.why)
    same = gates[0].setting if len({g.setting for g in gates}) == 1 else None
    return replace(result, account=all(map(needs_account, gates)), why=why, setting=same)


def _with_ways_in(result: Gate, gates: Iterable[Gate], otherwise: Gate) -> Gate:
    ways = [w for g in gates if g.otherwise for w in g.why if w.reason is Reason.WAY_IN]
    why = _most_important([*ways, *otherwise.why])
    stops = all(g.stops_later for g in gates if g.otherwise)
    result = replace(result, stops_later=stops)
    return replace(result, opens=Opens.UNSURE, why=why, otherwise=otherwise)


def _most_important(why: Iterable[Why]) -> tuple[Why, ...]:
    """Each reason once. Those that doubt the login come first, so they are never cut off."""
    order = list(Reason)
    ways: dict[tuple, Why] = {}  # one for each function that has a second way in
    others = []
    for reason in why:
        if reason.reason is not Reason.WAY_IN:
            others.append(reason)
            continue
        known = ways.setdefault((reason.path, reason.name), reason)
        if (reason.more, reason.line) > (known.more, known.line):
            ways[reason.path, reason.name] = reason
    why = [*ways.values(), *others]
    return tuple(sorted(dict.fromkeys(why), key=lambda w: order.index(w.reason))[:_MAX_REASONS])
