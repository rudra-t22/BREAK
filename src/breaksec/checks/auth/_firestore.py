"""Firestore: which documents does the code use, and whom do the rules files let in?

Code names a document in two ways, and both become a `Call` with a path here:
    updateDoc(doc(db, "orders", id), {...})           in the browser: firestore.rules decide
    db.collection("orders").doc(id).update({...})     often firebase-admin, which skips the rules
"""

from __future__ import annotations

import re
from functools import lru_cache
from itertools import islice
from typing import NamedTuple

from breaksec.checks.auth._policies import Who
from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import Source
from breaksec.checks.secrets import _t14_firebase_rules as language
from breaksec.models import Repo
from breaksec.safety import is_test_code

_COMMANDS = {
    "get": "select",
    "getDoc": "select",
    "getDocs": "select",
    "onSnapshot": "select",
    "add": "insert",
    "addDoc": "insert",
    "create": "insert",  # fails if the document exists
    "update": "update",
    "updateDoc": "update",
    "set": "upsert",
    "setDoc": "upsert",
    "delete": "delete",
    "deleteDoc": "delete",
}
_FUNCTION = re.compile(
    r"(?<![\w.$])(getDocs?|onSnapshot|addDoc|updateDoc|setDoc|deleteDoc)(?:<\w{1,60}>)?(\()"
)
_METHOD = r"(get|onSnapshot|add|create|update|set|delete)(\()"
_USED = re.compile(rf"(?<![\w.$])(\w{{1,60}})\s?\.\s?{_METHOD}")  # ref.update(...), tx.update(ref)
_CHAIN = re.compile(r"(?<![\w.$])[\w.]{1,60}(?:\(\))?\s{0,50}\.collection(\()")
_NEXT = re.compile(r"[!?]?\s{0,50}\.\s?(\w{1,40})(\()")
_REFERENCE = re.compile(r"(?:query|doc|collection)(\()")
_SAVED = re.compile(r"\b(?:const|let|var)\s{1,9}(\w{1,60})(?:\s?:[^=\n]{1,80})?\s?=\s{0,99}")
_WORD = re.compile(r"\w{1,60}")
_LITERAL = re.compile(r"[\"'`]([^\"'`\n]{0,300})[\"'`]")
_READS = {"get", "list", "read"}
_OPERATIONS = {
    "select": _READS,
    "insert": {"create", "write"},
    "update": {"update", "write"},
    "upsert": {"create", "update", "write"},
    "delete": {"delete", "write"},
}

MAX_CALLS = 200  # in one function; only matters in hostile files


class Reference(NamedTuple):
    """A collection or document: `doc(db, "boards", id)` is ("boards", "*")."""

    path: tuple[str, ...]
    ids: tuple[tuple[str, int], ...]  # (collection, where the id of its document is written)


class Call(NamedTuple):
    start: int
    end: int
    name: str
    command: str  # select, insert, update, upsert or delete
    table: str  # the collection
    reference: Reference
    data: int  # where the new data starts, or 0
    in_chain: bool  # the style of firebase-admin

    @property
    def path(self) -> tuple[str, ...]:
        return self.reference.path


def _add(source: Source, found: Reference, parts: list[tuple[int, int]]) -> Reference:
    """The reference with `"boards", id` added to it."""
    path, ids = found
    for start, end in parts:
        text = _LITERAL.fullmatch(source.code[start:end].strip())
        steps = text[1].strip("/").split("/") if text else ["*"]
        for step in steps[:20]:
            if len(path) % 2 and path:  # after a collection comes the id of a document
                ids += ((path[-1], start),)
                step = "*"
            path += (step,)
    return Reference(path, ids)


def _read(source: Source, at: int, saved: dict[str, Reference]) -> tuple[Reference, list]:
    """The reference that starts here, and the calls after it: [(name, its "(")]."""
    nothing = Reference((), ())
    word, function = _WORD.match(source.bare, at), _REFERENCE.match(source.bare, at)
    chain = _CHAIN.match(source.bare, at)
    if function:
        parts = split(source, function.start(1))
        first = _read(source, parts[0][0], saved)[0] if parts else nothing
        return _add(source, first, [] if function[0][0] == "q" else parts[1:]), []
    if chain:
        found, opener = nothing, chain.start(1)
    elif word and word[0] in saved:
        found, opener = saved[word[0]], word.end() - 1
    else:
        return nothing, []
    if chain:
        found = _add(source, found, split(source, opener)[:1])
    rest, position = [], source.pairs.get(opener, opener) + 1
    for _ in range(20):
        after = _NEXT.match(source.bare, position)
        if not after:
            break
        if after[1] in ("doc", "collection"):
            found = _add(source, found, split(source, after.start(2))[:1])
        else:
            rest.append((after[1], after.start(2)))
        position = source.pairs.get(after.start(2), after.end()) + 1
    return found, rest


def calls(source: Source, start: int, end: int) -> list[Call]:
    """The reads and writes of Firestore between two positions, in order."""
    if not re.search(r"\b[a-z]{3,6}Docs?\(|onSnapshot|ollection\(", source.bare[start:end]):
        return []
    saved: dict[str, Reference] = {}
    for match in islice(_SAVED.finditer(source.bare, start, end), 2_000):
        reference, rest = _read(source, match.end(), saved)
        if reference.path and not {name for name, _ in rest} & _COMMANDS.keys():
            saved[match[1]] = reference
    found: list[Call] = []

    def add(at: int, name: str, opener: int, reference: Reference, data: int, chain: bool) -> None:
        # In `doc(db, name, id)` we don't know the collection.
        if reference.path and "*" not in reference.path[::2]:
            close, table = source.pairs.get(opener, opener), reference.path[::2][-1]
            command = _COMMANDS[name]
            found.append(Call(at, close, name, command, table, reference, data, chain))

    for match in islice(_FUNCTION.finditer(source.bare, start, end), MAX_CALLS):
        parts = split(source, match.start(2))
        if parts:
            data = parts[1][0] if len(parts) > 1 else 0
            reference = _read(source, parts[0][0], saved)[0]
            add(match.start(), match[1], match.start(2), reference, data, False)
    for match in islice(_CHAIN.finditer(source.bare, start, end), MAX_CALLS):
        reference, rest = _read(source, match.start(), saved)
        for name, opener in rest:
            if name in _COMMANDS:
                add(match.start(), name, opener, reference, opener + 1, True)
    for match in islice(_USED.finditer(source.bare, start, end), MAX_CALLS):
        name, opener = match[2], match.start(3)
        if match[1] in saved:
            add(match.start(), name, opener, saved[match[1]], opener + 1, True)
        elif name != "add":  # tx.update(ref, {...})
            parts = split(source, opener)
            reference = _read(source, parts[0][0], saved)[0] if parts else Reference((), ())
            data = parts[1][0] if len(parts) > 1 else 0
            add(match.start(), name, opener, reference, data, True)
    return sorted(found, key=lambda call: call.start)


class FirestoreRules:
    """The answers of one firestore.rules file."""

    def __init__(self, text: str) -> None:
        self.allows: list[tuple[tuple[str, ...], set[str], Who]] = []
        self.known = bool(text)
        budget = [language.BUDGET]
        try:
            for allow in language.parse(language.tokenize(text)):
                segments = allow.scope.segments
                if segments[:1] == ("databases",) and segments[2:3] == ("documents",):
                    segments = segments[3:]
                wildcards = {s[1:-1] for s in segments if s.startswith("{")}
                verdict = language.judge(allow.condition, allow.scope, wildcards, budget)
                self.allows.append((segments, allow.operations, _who(verdict)))
        except language.TooComplex:
            self.known = False  # threat 14 says so

    def who(self, call: Call) -> Who:
        """Who may do this? One `allow` that says yes is enough."""
        if not self.known:
            return Who.UNKNOWN
        path = call.path + ("*",) if len(call.path) % 2 else call.path
        wanted = _OPERATIONS[call.command]
        found = [who for rule, does, who in self.allows if does & wanted and _covers(rule, path)]
        return max(found, default=Who.ADMIN)


def _who(verdict: language.Verdict) -> Who:
    if verdict.level == language.NEVER:
        return Who.ADMIN
    if verdict.guard and verdict.level != language.RULE:
        return Who.RULE  # everyone, but only for some fields
    if verdict.level != language.RULE:
        return Who.OPEN
    if re.search(r"(?i)admin|role|staff|token\.email\b", verdict.words):
        return Who.ADMIN
    return Who.OWNER if "auth.uid" in verdict.words and not verdict.guard else Who.RULE


def _covers(rule: tuple[str, ...], path: tuple[str, ...]) -> bool:
    """Is `match /boards/{id}` about this document?"""
    for i, part in enumerate(rule):
        if part.endswith("=**}"):
            return len(path) >= i
        if i >= len(path) or not (part.startswith("{") or path[i] in (part, "*")):
            return False
    return len(rule) == len(path)


@lru_cache(maxsize=4)
def _parse(text: str) -> FirestoreRules:
    return FirestoreRules(text)


def firestore_rules(repo: Repo, app: str) -> FirestoreRules:
    """The rules of the app in this folder. Without a file, every answer is UNKNOWN."""
    files = [
        path
        for path, text in repo.files.items()
        if path.endswith(".rules") and "cloud.firestore" in text and not is_test_code(path)
    ]
    if len(files) != 1:
        files = [path for path in files if path == f"{app}firestore.rules"]
    return _parse(repo.files[files[0]] if files else "")
