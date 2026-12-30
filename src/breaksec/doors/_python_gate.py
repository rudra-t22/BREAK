"""What the code has proven about the visitor at some place."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from breaksec.doors._door import Opens


@dataclass(frozen=True)
class Gate:
    opens: Opens = Opens.EVERYONE
    personal: bool = False  # it compared the visitor with the owner of something
    asked: frozenset[int] = field(default=frozenset(), compare=False)  # which `if` asked for a role


OPEN = Gate()
LOGIN = Gate(Opens.ACCOUNT)
PERSONAL = Gate(Opens.ACCOUNT, True)
CERTAIN = Gate(Opens.CERTAIN)
UNSURE = Gate(Opens.UNSURE)
_AFTER_EACH_OTHER = [Opens.EVERYONE, Opens.ACCOUNT, Opens.UNSURE, Opens.CERTAIN]
_WAYS = [Opens.EVERYONE, Opens.UNSURE, Opens.ACCOUNT, Opens.CERTAIN]


def both(*gates: Gate) -> Gate:
    """Two checks after each other: the stricter one counts. A login and a check that we don't
    understand give UNSURE, because the second one may ask for more."""
    opens = max((g.opens for g in gates), key=_AFTER_EACH_OTHER.index, default=Opens.EVERYONE)
    return Gate(opens, any(g.personal for g in gates), frozenset().union(*(g.asked for g in gates)))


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
    return Gate(opens, personal and any(g.personal for g in gates), asked)
