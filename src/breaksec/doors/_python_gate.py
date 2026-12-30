"""What the code has proven about the visitor at some place."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from breaksec.doors._door import Opens


@dataclass(frozen=True)
class Gate:
    opens: Opens = Opens.EVERYONE
    personal: bool = False  # it compared the visitor with the owner of something


OPEN = Gate()
LOGIN = Gate(Opens.ACCOUNT)
CERTAIN = Gate(Opens.CERTAIN)
UNSURE = Gate(Opens.UNSURE)
_AFTER_EACH_OTHER = [Opens.EVERYONE, Opens.ACCOUNT, Opens.UNSURE, Opens.CERTAIN]
_WAYS = [Opens.EVERYONE, Opens.UNSURE, Opens.ACCOUNT, Opens.CERTAIN]


def both(*gates: Gate) -> Gate:
    """Two checks after each other: the stricter one counts. A login and a check that we don't
    understand give UNSURE, because the second one may ask for more."""
    opens = max((g.opens for g in gates), key=_AFTER_EACH_OTHER.index, default=Opens.EVERYONE)
    return Gate(opens, any(g.personal for g in gates))


def either(gates: Iterable[Gate]) -> Gate:
    """Two ways to the same place: the easier one counts."""
    gates = list(gates)
    opens = min((g.opens for g in gates), key=_WAYS.index, default=Opens.EVERYONE)
    # "the owner or an admin" is still about who is asking
    personal = all(g.personal or g.opens is Opens.CERTAIN for g in gates)
    return Gate(opens, personal and any(g.personal for g in gates))
