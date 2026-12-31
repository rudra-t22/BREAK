"""Is the check about the same crew as the thing that is changed?

    DELETE /boats/5?crew_id=1

"Are you in crew 1?" says nothing about boat 5, unless the boat is looked up with crew 1 too. So for
each value we keep its sources: which things that the caller sent does it depend on? A boat that was
found with `boat_id` has the source "boat_id", and so has `boat.crew_id`. If the check and the act
share no source, being in the crew proves no more than having an account."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_rows as rows
from breaksec.doors import _python_words as w
from breaksec.doors._python_gate import Gate

if TYPE_CHECKING:
    from breaksec.doors._python_reader import Act, Reading, Story

Sources = frozenset[str]
NOTHING: Sources = frozenset()
UNKNOWN: Sources = frozenset({"?"})  # it depends on something that we can't follow
_NO_INPUT = re.compile(
    r"(?i)^(self|cls|db|\w*session|conn\w*|cur(sor)?|cache|redis|settings|config|client|logger"
    r"|background_tasks|response|args|view)$"
)
_REQUEST = re.compile(r"^(self\.|flask\.|quart\.)?(request|req)$")
_IN_ADDRESS = re.compile(r"(^|\.)(kwargs|view_args|path_params|match_info)$")
_WHOLE = {"dict", "model_dump", "get_json", "json", "form", "to_dict", "copy"}
_MAX_NAMES = 60  # sources of one value
_MAX_CHECKS = 60


class Ties:
    """The sources of the variables in one function"""

    def __init__(self, reading: Reading, given: Iterable[tuple[str, Sources, str]]) -> None:
        self.reading = reading
        self.on = reading.reader.has_groups  # most apps have none, and then this is no work
        self.sources_of: dict[str, Sources] = {}
        self.inputs: dict[str, str] = {}  # crew = body.crew_id: `crew` is that input
        for name, sources, key in given:
            self.sources_of[name] = sources
            if key:
                self.inputs[name] = key

    def bind(self, name: str, value: ast.expr) -> None:
        if not self.on or (isinstance(value, ast.Constant) and value.value is None):
            return
        found, key = self.sources(value), self.input(value)
        before = self.sources_of.get(name)
        if before and name not in t.names(value) and before != found:
            # Another value, maybe only on one way through the code.
            found, key = (found & before) or UNKNOWN, ""
        self.sources_of[name] = found
        self.inputs.pop(name, None)
        if key:
            self.inputs[name] = key

    def input(self, node: ast.AST | None) -> str:
        """`body.crew_id`, if that is a thing that the caller sent. "" for all else."""
        self.reading.reader.step()
        name = t.dotted(node) if isinstance(node, ast.Name | ast.Attribute) else ""
        if _REQUEST.match(name):
            return "request"
        if _IN_ADDRESS.search(name):
            return "address"
        if isinstance(node, ast.Name):
            return self._name(name)
        if isinstance(node, ast.Await):
            return self.input(node.value)
        if isinstance(node, ast.Attribute):
            return self._part(node.value, node.attr)
        if isinstance(node, ast.Subscript):
            return self._part(node.value, t.text_of(node.slice))
        if not isinstance(node, ast.Call):
            return ""
        last, before = w.last(node), getattr(node.func, "value", None)
        if before is None:  # int(crew_id)
            plain = w.CONVERSIONS.match(last) and len(node.args) == 1
            return self.input(node.args[0]) if plain else ""
        if last in ("get", "getlist", "pop") and node.args:
            return self._part(before, t.text_of(node.args[0]))
        if last in _WHOLE or w.CONVERSIONS.match(last):
            return self.input(before)
        return ""

    def _name(self, name: str) -> str:
        reading = self.reading
        if name in self.sources_of:
            return self.inputs.get(name, "")
        if name not in reading.args or reading.depth or _NO_INPUT.match(name):
            return ""
        if (id(reading.function), name) in reading.reader.given_by:
            return ""  # Depends(..) made it
        return "" if reading.scope.get(name) == "visitor" else name

    def _part(self, holder: ast.expr, name: str) -> str:
        before = self.input(holder)
        if not before or not name:
            return before
        return name if before == "address" else f"{before}.{name}"

    def sources(self, node: ast.AST | None) -> Sources:
        """Everything from the caller that this value depends on"""
        if not self.on or node is None or isinstance(node, ast.Constant | ast.Lambda):
            return NOTHING
        self.reading.reader.step()
        if isinstance(node, ast.expr) and self.reading.kind(node) == "visitor":
            return NOTHING
        if key := self.input(node):
            return frozenset({key})
        if isinstance(node, ast.Name):
            return self._of_name(node.id)
        if isinstance(node, ast.Compare):
            if not all(isinstance(op, ast.Eq | ast.In | ast.Is) for op in node.ops):
                return NOTHING  # Boat.crew_id != crew_id: all but that one
        elif isinstance(node, ast.BoolOp) or isinstance(getattr(node, "op", None), ast.BitOr):
            if isinstance(node.op, ast.Or | ast.BitOr):
                return UNKNOWN  # one of them is enough
        elif isinstance(node, ast.Call):
            if w.last(node) in ("or_", "not_", "exclude"):
                return UNKNOWN
            parts = [*node.args, *(k.value for k in node.keywords)]
            return self.together([getattr(node.func, "value", None), *parts])
        return self.together(ast.iter_child_nodes(node))

    def together(self, nodes: Iterable[ast.AST | None]) -> Sources:
        found = NOTHING.union(*map(self.sources, nodes))
        return found if len(found) <= _MAX_NAMES else UNKNOWN

    def _of_name(self, name: str) -> Sources:
        reading = self.reading
        if name in self.sources_of:
            return self.sources_of[name]
        if name not in reading.args or _NO_INPUT.match(name):
            return NOTHING
        # A helper isn't told what we can't follow.
        return reading.reader.given_by.get((id(reading.function), name), UNKNOWN)

    def of_act(self, links: list[ast.Call], sql: str) -> Sources:
        """With what is the thing found that this call changes? The new values don't count:
        `UPDATE boats SET crew_id = 1 WHERE id = 5` can be a boat of any crew."""
        if not self.on:
            return NOTHING
        if sql and not re.match(r"(?i)\s*insert", sql):
            for link in links:
                if any(map(w.sql_text, link.args)):
                    return self.together(value for _, value in rows.sql_pairs(sql, link))
        found = [getattr(links[-1].func, "value", None)]
        for link in links:
            last = w.last(link)
            if last == "exclude" or (last in ("update", "values") and len(links) > 1):
                continue
            only = 1 if re.search(r"^(find_one_and_|replace_|update_)", last) else None
            found += [*link.args[:only], *(k.value for k in link.keywords)]
        return self.together(found)

    def given_to(self, given: list[tuple[str | None, ast.expr]]) -> tuple:
        """What a helper is told about the sources of its parameters"""
        if not self.on:
            return ()
        known = [(name, self.sources(value), self.input(value)) for name, value in given if name]
        return tuple(sorted((k for k in known if k[1]), key=lambda k: k[0]))


def _shares(act: set[str], check: Sources) -> bool:
    """Boat(**body.dict()) uses all of the body, so also body.crew_id."""
    return any(key == a or key.startswith(f"{a}.") for a in act - UNKNOWN for key in check)


def is_loose(total: Gate, acts: list[Act], story: Story, writes: bool) -> bool:
    """Is there a check for a group that has nothing to do with the thing behind this door?
    `acts`: the worst things that happen there, without the search for the member itself."""
    checks = all_of(total, "named")
    same = {pair for pair in all_of(total, "tied") if not pair & UNKNOWN}
    if not checks or len(checks) > _MAX_CHECKS:
        return bool(checks)
    same = same if len(same) <= _MAX_CHECKS else set()  # a hostile function could have thousands

    def is_tied(sources: Sources) -> bool:
        act = set(sources)
        for _ in same:  # `if boat.crew_id != crew_id: raise ..` makes them one
            for pair in same:
                if _shares(act, pair):
                    act |= pair
        return all(_shares(act, check) for check in checks)

    if not acts:  # we see no database, but maybe a function that we can't read gets a number
        return any(not is_tied(sources) for sources in story.handed)
    tied = [is_tied(act.sources) for act in acts]
    if writes:
        return not all(tied)
    lost = any(act.sources and not ok for act, ok in zip(acts, tied, strict=True))
    return lost or not any(tied)


def all_of(gate: Gate | None, what: str) -> frozenset[Sources]:
    return getattr(gate, what) | all_of(gate.otherwise, what) if gate else frozenset()
