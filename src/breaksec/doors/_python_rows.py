"""Whose row is it, and which permissions does somebody have?

`crew.scalar(select(Membership).where(Membership.crew_id == 5, Membership.user_id == me.id))` finds
the visitor's own place in a crew. `set(needed) <= me.permissions` asks if nothing is missing."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Reason
from breaksec.doors._python_gate import CERTAIN, LOGIN, Gate, unsure

if TYPE_CHECKING:
    from breaksec.doors._python_app import PythonApp
    from breaksec.doors._python_reader import Reading

_ONE_ROW = re.compile(
    r"^(get|first|one|one_or_none|scalar|scalar_one(_or_none)?|fetchone|fetchrow|fetch_one|find_one"
    r"|find_first|find_unique|get_or_none|aget|afirst|first_or_404|one_or_404|get_or_404|single"
    r"|maybe_single|get_object_or_404|aget_object_or_404|a?exists|a?count|next)$"
)
_OR = re.compile(r"^(or_|not_|Q|union|exclude)$")
# The column that says who somebody is. `me.crew_id` is a detail that others have too.
_WHO = re.compile(
    r"(?i)^((user|account|member|person|auth|clerk|firebase|profile|customer|student|employee)?_?"
    r"(id|pk|uid|pid|sub|ref)|email|username|login|user|me)?$"
)
# Somebody else made such a row for this person: it says who belongs to a group.
_GROUP = re.compile(
    r"(?i)(member(ship)?|collaborator|participant|enrol(l)?ment)s?$"
    r"|(user|project|team|org|group|crew)_?(users?|roles?|access)$"
)
_HOLDS_ROLES = re.compile(
    r"(?i)(role|member|collaborator|participant|permission|access)s?(_by_\w+)?$"
)
_ROLE = re.compile(
    r"(?i)admin|role|staff|perm(?!anent)|moderator|manager|^can_|scope|access|privil"
)
_PLACE = re.compile(r"(\w{1,60})\s*=\s*(\?|%s|\$\d{1,3}|:\w{1,60}|%\(\w{1,60}\)s)")
_PERSON = re.compile(r"(?i)(^|_)(user|member|person|account|owner|uid|sub|email)")
# Who invited somebody, or made the row, isn't the one that the row is about.
_MADE_BY = re.compile(r"(?i)(?<!owned)_by(_id)?$")
# Somebody who asked to join, or who had to go
_NOT_IN = re.compile(r"(?i)pending|invited|request|reject|declin|bann|block|removed|^left$")
_GROUP_ID = re.compile(r"(?i)\w_?(id|slug|uuid)$|team|group|crew|project|org|board|room|club")
_ALL_SAME = {"set", "frozenset", "list", "tuple", "sorted"}
_MAX_PARTS = 400  # of one search

Pair = tuple[str, ast.expr]


def own_row(reading: Reading, links: list[ast.Call]) -> bool:
    """Is this one row, found with who the visitor is?"""
    pairs = _asked(reading, links)
    asked = [(_mine(reading, column, value), column) for column, value in pairs]
    if any(map(_GROUP.search, _tables(_whole(reading, links)))):
        if any(_NOT_IN.search(t.text_of(value)) for _, value in pairs):
            return False
        asked = [(mine and not _MADE_BY.search(column), column) for mine, column in asked]
    persons = [mine for mine, column in asked if _PERSON.search(column)]
    return any(mine for mine, _ in asked) and (any(persons) or not persons)


def has_groups(app: PythonApp) -> bool:
    """Is there anything in this app that could be a list of members?"""
    words = set()
    for node in (n for tree in app.trees.values() for n in t.everything(tree)):
        if isinstance(node, ast.Name | ast.Attribute):
            words.add(t.last_name(node))
        elif text := t.text_of(node):  # client.table("memberships")
            words |= {text, *w.SQL_TABLE.findall(text)}
    return any(_GROUP.search(x) or _HOLDS_ROLES.search(x) for x in words)


def claims_to_be(reading: Reading, links: list[ast.Call]) -> bool:
    """User.id == request.headers["Authorization"]: anybody can write a number there. But
    Session.token == .. is a secret that only one person knows."""
    if any(map(w.is_token, _tables(_whole(reading, links)))):
        return False  # the number of a Session is such a secret too
    asked = _asked(reading, links, one=False)
    sent = [column for column, value in asked if reading.kind(value) == "token"]
    return bool(sent) and all(_WHO.search(c) and not w.is_token(c) for c in sent if c)


def _in_list(links: list[ast.Call]) -> ast.expr | None:
    """team.members in next((m for m in team.members if m.user_id == me.id), None)"""
    loop = links[0].args[0] if w.last(links[0]) == "next" and links[0].args else None
    if not isinstance(loop, ast.GeneratorExp) or len(loop.generators) != 1:
        return None
    return loop.generators[0].iter if loop.generators[0].ifs else None


def is_self(reading: Reading, links: list[ast.Call]) -> bool:
    """SELECT * FROM users WHERE id = ?: this row is the visitor, nothing else is asked."""
    asked = [
        column for column, value in _asked(reading, links) if not isinstance(value, ast.Constant)
    ]
    person = asked == ["_id"] or any(map(w.PERSON_MODEL.search, _tables(_whole(reading, links))))
    return len(asked) == 1 and person


def in_group(reading: Reading, links: list[ast.Call]) -> bool:
    """The visitor's place in one group: found with the visitor, and with something else that isn't
    the visitor's too (`Membership.crew_id == me.crew_id` finds something for everybody)."""
    asked = _asked(reading, links)
    if listed := _in_list(links):
        return reading.one_group(listed) and own_row(reading, links)
    # `members` can also be the table of all accounts. Then only the number of a group counts.
    tables = _tables(_whole(reading, links))
    accounts = any(map(w.PERSON_MODEL.search, tables))
    other = any(
        reading.setting(value) is False
        and reading.kind(value) not in ("visitor", "mine")
        and (not accounts or _GROUP_ID.search(column))
        for column, value in asked
    )
    return other and any(map(_GROUP.search, tables)) and own_row(reading, links)


def _mine(reading: Reading, column: str, value: ast.expr) -> bool:
    if w.DONE_BY.search(column) or w.NOT_A_PERSON.search(column):
        return False
    if reading.kind(value) != "visitor":
        return False
    return bool(_WHO.search(value.id if isinstance(value, ast.Name) else t.last_name(value))) or (
        isinstance(value, ast.Name)
    )


def _asked(reading: Reading, links: list[ast.Call], one: bool = True) -> list[Pair]:
    """(column, value) of each test, if all of them must be true. [] if we can't tell."""
    if one and not _ONE_ROW.match(w.last(links[0])):
        return []
    links = _whole(reading, links)
    pairs: list[Pair] = []
    parts = [n for link in links for a in (*link.args, *link.keywords) for n in ast.walk(a)]
    if len(parts) > _MAX_PARTS:
        return []
    for node in (*links, *parts):
        if isinstance(node, ast.Call):
            sql = next(filter(None, map(w.sql_text, node.args)), "")
            if sql:
                found = sql_pairs(sql, node)
                if not found:
                    return []
                pairs += found
            elif _OR.match(w.last(node)):
                return []
            pairs += [(k.arg, k.value) for k in node.keywords if k.arg]
            if w.last(node) == "eq" and len(node.args) == 2:
                pairs.append((t.text_of(node.args[0]), node.args[1]))
        elif isinstance(node, ast.BoolOp) or isinstance(getattr(node, "op", None), ast.BitOr):
            return []
        elif isinstance(node, ast.Compare) and isinstance(node.ops[0], ast.Eq):
            pairs.append((t.last_name(node.left), node.comparators[0]))
        elif isinstance(node, ast.Dict):
            keys = [t.text_of(k) for k in node.keys]
            if any(k.startswith("$") for k in keys):
                return []
            pairs += zip(keys, node.values, strict=True)
    return pairs


def _whole(reading: Reading, links: list[ast.Call]) -> list[ast.Call]:
    """Also the steps before: found = select(Boat), found = found.where(..), db.scalar(found)"""
    names = {a.id for link in links for a in link.args if isinstance(a, ast.Name)}
    names.add(t.dotted(links[-1].func).split(".")[0])
    steps = [step for name in sorted(names) for step in reading.steps_to(name)]
    return [*links, *steps[:20]]


def sql_pairs(sql: str, call: ast.Call) -> list[Pair]:
    """WHERE crew_id = ? AND user_id = ?, with the values that are given for the question marks"""
    where = re.split(r"(?i)\swhere\s", sql)
    if len(where) != 2 or re.search(r"(?i)\sor\s|\snot\s|\sunion\s", where[1]):
        return []
    given = call.args[1:]
    if len(given) == 1 and isinstance(given[0], ast.Tuple | ast.List):
        given = given[0].elts
    named = {}
    if len(given) == 1 and isinstance(given[0], ast.Dict):
        named = dict(zip(map(t.text_of, given[0].keys), given[0].values, strict=True))
    before = len(re.findall(r"\?|%s", where[0]))
    pairs, place = [], before
    for column, mark in _PLACE.findall(where[1]):
        value = None
        if mark in ("?", "%s"):
            value = given[place] if place < len(given) else None
            place += 1
        elif mark[0] == "$":
            number = int(mark[1:]) - 1
            value = given[number] if 0 <= number < len(given) else None
        else:
            value = named.get(mark.strip(":%()s") if mark[0] == ":" else mark[2:-2])
        if value is not None:
            pairs.append((column, value))
    return pairs


def _tables(links: list[ast.Call]) -> set[str]:
    """Membership in select(Membership).where(Membership.crew_id == 5), and db.memberships"""
    words = set(t.dotted(links[0].func).split(".")[:-1])
    for link in links:
        for node in (n for a in link.args for n in ast.walk(a)):
            if isinstance(node, ast.Name | ast.Attribute):
                name = t.dotted(node).split(".")  # a model: Membership, models.Membership
                words.update(name if name[-1][:1].isupper() else name[:-1])
            elif isinstance(node, ast.Call | ast.Constant | ast.JoinedStr):
                words.update(w.SQL_TABLE.findall(w.sql_text(node)))
                words.add(t.text_of(node))  # collection("memberships")
    return words


def by_visitor(reading: Reading, node: ast.expr) -> bool:
    """crew.roles[me.id] or crew.members.get(me.id): what a list says about the visitor"""
    if isinstance(node, ast.Subscript):
        holder, key = node.value, node.slice
    elif isinstance(node, ast.Call) and w.last(node) == "get" and node.args:
        holder, key = getattr(node.func, "value", None), node.args[0]
    else:
        return False
    if not isinstance(holder, ast.Name | ast.Attribute | ast.Subscript):
        return False
    return bool(_HOLDS_ROLES.search(t.last_name(holder))) and _mine(reading, "", key)


def role_name(node: ast.expr) -> str:
    """`role` in row.role, row["role"] or in the variable `role`. "" if it is no role: everybody
    chooses the kind or the state of their own order."""
    name = t.last_name(node)
    return name if _ROLE.search(name) else ""


# Permissions as sets


def permissions(reading: Reading, test: ast.expr, truth: bool, forbids: bool) -> Gate | None:
    """None if this isn't about a list of permissions."""
    found = _compared(test, truth) or _listed(test, truth)
    if not found:
        return None
    needed, held, every = found
    if isinstance(held, ast.expr):
        if not every and _theirs(reading, needed) and not _theirs(reading, held):
            needed, held = held, needed  # any(p in needed for p in me.permissions)
        names = w.words(_plain(reading, held)).split()
        if not _theirs(reading, held) or not any(map(w.ROLE.search, names)):
            return None
        gate = LOGIN if w.only_ordinary(needed) else CERTAIN
        gate = reading.with_doubt(gate, held)
    else:  # `user.can(p)` for each of them
        gate = reading.proves(held[0], held[1], forbids)
        if gate.opens is not CERTAIN.opens:
            return None if gate == Gate() else gate
    doubt = reading.kind(needed) or reading.sent(needed)
    if doubt or (every and not something(reading, needed)):
        # All of nothing is always true.
        return unsure(Reason.CHECK, reading.path, test, reading.place[1])
    return gate


def _theirs(reading: Reading, node: ast.expr) -> bool:
    return reading.kind(node) in ("visitor", "member")


def _compared(test: ast.expr, truth: bool) -> tuple | None:
    """(needed, held, are all of them needed?) in `needed <= held`"""
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and truth:
        left, right = test.left, test.comparators[0]
        if isinstance(test.ops[0], ast.LtE | ast.Lt):
            return left, right, True
        if isinstance(test.ops[0], ast.GtE | ast.Gt):
            return right, left, True
    if isinstance(test, ast.BinOp):
        if isinstance(test.op, ast.Sub) and not truth:
            return test.left, test.right, True
        if isinstance(test.op, ast.BitAnd) and truth:
            return test.left, test.right, False
    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute) and len(test.args) == 1:
        before, given = test.func.value, test.args[0]
        if test.func.attr == "issubset" and truth:
            return before, given, True
        if test.func.attr == "issuperset" and truth:
            return given, before, True
        if test.func.attr == "difference" and not truth:
            return before, given, True
        if (test.func.attr, truth) in (("intersection", True), ("isdisjoint", False)):
            return before, given, False
    return None


def _listed(test: ast.expr, truth: bool) -> tuple | None:
    """all(p in held for p in needed), and [p for p in needed if p not in held]"""
    loop, wanted, every, ifs = test, None, False, 1
    if isinstance(test, ast.Call) and t.dotted(test) in ("any", "all") and len(test.args) == 1:
        loop, every, ifs = test.args[0], t.dotted(test) == "all", 0
        wanted = getattr(loop, "elt", None)
        if every and not truth:
            return None  # not all of them: that proves nothing
    if not isinstance(loop, ast.GeneratorExp | ast.ListComp | ast.SetComp):
        return None
    if len(loop.generators) != 1 or len(loop.generators[0].ifs) != ifs:
        return None
    part = loop.generators[0]
    if ifs:
        wanted = part.ifs[0]
    # Now: `every`: true for all of them. If not: true for one of them (truth), or for none.
    want = every or truth
    needs_all = every or not truth
    while isinstance(wanted, ast.UnaryOp) and isinstance(wanted.op, ast.Not):
        wanted, want = wanted.operand, not want
    if isinstance(wanted, ast.Compare) and len(wanted.ops) == 1:
        if t.dotted(wanted.left) == t.dotted(part.target):
            there = isinstance(wanted.ops[0], ast.In)
            if there is want and isinstance(wanted.ops[0], ast.In | ast.NotIn):
                return part.iter, wanted.comparators[0], needs_all
            return None
    return part.iter, (wanted, want), needs_all


def _plain(reading: Reading, node: ast.expr) -> ast.expr:
    """me.permissions in set(me.permissions), also if a variable holds it"""
    for _ in range(4):
        if isinstance(node, ast.Call) and t.dotted(node) in _ALL_SAME and len(node.args) == 1:
            node = node.args[0]
        elif isinstance(node, ast.Name) and node.id in reading.tests:
            node = reading.tests[node.id]
        else:
            break
    return node


def something(reading: Reading, node: ast.expr) -> bool:
    """Is there surely something in this list?"""
    node = _plain(reading, node)
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return any(not isinstance(e, ast.Starred) for e in node.elts)
    if t.dotted(node) in reading.filled:
        return True
    return isinstance(node, ast.Name | ast.Attribute) and bool(reading.constants(node))


def filled(app: PythonApp, path: str, node: ast.expr) -> bool:
    """The same for what a check is made with: needs(["close"]) or needs(CLOSERS)"""
    node = unwrapped(node)
    if isinstance(node, ast.Name | ast.Attribute):
        found = app.find(path, t.dotted(node))
        if not found or app.grows(found[0], t.dotted(node).split(".")[-1]):
            return False
        node = unwrapped(found[1])
    if not isinstance(node, ast.List | ast.Tuple | ast.Set):
        return False
    return any(not isinstance(e, ast.Starred) for e in node.elts)


def unwrapped(node: ast.AST) -> ast.AST:
    """`needed` in set(needed)"""
    same = isinstance(node, ast.Call) and t.dotted(node) in _ALL_SAME and len(node.args) == 1
    return node.args[0] if same else node
