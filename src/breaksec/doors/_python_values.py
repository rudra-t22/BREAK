"""What does a variable hold, if the code can take several ways to get there?

    diver = None
    if settings.pool_day:
        diver = POOL_DIVER
    else:
        diver = read_pass(request)

If `diver` is there after this, either somebody has a pass or it is a pool day. So for each value we
keep what is proven if it is there (`yes`), and what is proven if it is empty (`no`)."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Reason, Why
from breaksec.doors._python_gate import LOGIN, OPEN, PERSONAL, Gate, either, is_open, needs_account
from breaksec.doors._python_gate import with_way_in as add_way_in

KINDS = ("visitor", "member", "mine", "token", "row")  # the most telling first


def first_kind(kinds: Iterable[str]) -> str:
    return min((k for k in kinds if k), key=KINDS.index, default="")


@dataclass(frozen=True)
class Value:
    kind: str = ""
    yes: Gate | None = OPEN  # None: it is surely empty
    no: Gate | None = OPEN  # None: there surely is something
    hollow: bool = False  # it may be {} or False. Then `is None` finds nothing missing
    node: ast.expr | None = None  # the code of the value, if it is only one


def unknown(kind: str) -> Value:
    """A value of which we only know the kind"""
    return Value(kind, {"visitor": LOGIN, "member": PERSONAL, "mine": PERSONAL}.get(kind, OPEN))


def join(values: list[Value], place: tuple[str, str]) -> Value:
    """After an `if`: the variable holds one of these. `place`: the file and the function."""
    first = values[0]
    if all(v == first and v.node is first.node for v in values):
        return first
    full = [v for v in values if v.yes is not None]
    empty = [v.no for v in values if v.no is not None]
    kind = mixed_kind([(v.node, v.kind) for v in full])
    ways = [(v.node, v.yes) for v in full]
    person = kind == "visitor" and not any(map(_is_role, full))
    yes = (way_in(ways, place) if person else None) or either(g for _, g in ways)
    node = full[0].node if len(full) == 1 else None
    return Value(
        kind, yes if full else None, either(empty) if empty else None,
        any(v.hollow for v in values), node,
    )  # fmt: skip


def _is_role(value: Value) -> bool:
    return bool(w.ROLE.search(t.last_name(value.node)))


def mixed_kind(ways: list[tuple[ast.expr | None, str]]) -> str:
    """The kind of `me.role or "guest"`. In `body.role or me.role` it may be what the caller wants
    to be, so that is no longer a role of the visitor."""
    kind = first_kind(k for _, k in ways)
    if kind not in ("visitor", "member"):
        return kind
    roles = any(w.ROLE.search(t.last_name(v)) for v, k in ways if k == kind)
    plain = all(
        k == kind or (isinstance(v, ast.Constant) and str(v.value).lower() in w.NO_ROLE)
        for v, k in ways
    )
    return "" if roles and not plain else kind


def way_in(ways: list[tuple[ast.expr | None, Gate]], place: tuple[str, str]) -> Gate | None:
    """One of these is the visitor, and one is somebody without a login: `return POOL_DIVER`"""
    guests = [(v, g) for v, g in ways if is_open(g)]
    others = [g for _, g in ways if not is_open(g)]
    if not guests or not any(needs_account(g) or g.otherwise for g in others):
        return None
    if any(v is not None and w.NOBODY.search(w.words(v)) for v, _ in guests):
        return None  # AnonymousUser() is nobody
    path, name = place
    line = next((v.lineno for v, _ in guests if v is not None and hasattr(v, "lineno")), 0)
    if not line:
        return None
    return add_way_in(either(others), Why(Reason.WAY_IN, path, line, name, len(guests) - 1))
