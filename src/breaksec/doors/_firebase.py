"""Doors of a Firebase app: Firestore collections, Realtime Database paths and Storage folders.

The rules files are cut into words by threat 14's reader. Here each condition gets an Answer. The
same rule can mean different things for a new document and an old one, so we ask once per use.
"""

from __future__ import annotations

import re

from breaksec.checks.secrets import _t14_firebase_rules as rules
from breaksec.checks.secrets.t14_firebase import _PREFIXES, _kind
from breaksec.doors._answer import USES, Answer, Use, table_doors
from breaksec.doors._door import Door
from breaksec.doors._sql_rules import _ORDINARY_ROLES
from breaksec.models import Repo

_OPERATIONS = {
    "select": {"read", "get", "list"},
    "insert": {"write", "create"},
    "update": {"write", "update"},
    "delete": {"write", "delete"},
}
_THINGS = {"firestore": "collection", "database": "database path", "storage": "storage folder"}
_ALL = {
    "firestore": "every collection",
    "database": "the whole Realtime Database",
    "storage": "all uploaded files",
}
MAX_RULES = 2_000  # in one file; each place is compared with each rule

_UID = r"(?:request\.)?auth(?:\.uid|\.token\.sub|\.token\.user_id)"
_SIGNED_IN = re.compile(
    rf"(?:request\.)?auth\.uid!=null|(?:request\.)?auth\.uid is string|{_UID}!=(?:''|\"\")"
    r"|(?:request\.)?auth\.token\.(?:email_verified|email|phone_number)(?:==true|!=null)?"
    r"|(?:request\.)?auth\.token\.firebase\.sign_in_provider!=['\"]anonymous['\"]"
)
_ABOUT_WHO = re.compile(r"\bauth\b")
_NEW_DATA = re.compile(r"request\.resource\.data|\bnewData\b")
_OLD_DATA = re.compile(r"(?<!request\.)\bresource\b|(?<![\w.])data\.|\bget\(|\bexists\(|\broot\.")
_NO_OLD = re.compile(r"!data\.exists\(\)|(?:data\.val\(\)|(?<!request\.)\bresource)==null")
_HAS_OLD = re.compile(r"data\.exists\(\)|(?:data\.val\(\)|resource)!=null")
_NO_NEW = re.compile(r"!newData\.exists\(\)|(?:newData\.val\(\)|request\.resource)==null")
_HAS_NEW = re.compile(r"newData\.exists\(\)|(?:newData\.val\(\)|request\.resource)!=null")
_STRING = re.compile(r"'([^']*)'|\"([^\"]*)\"")
_FLAG = r"(?:is_?)?(?:super_?)?(?:admin|staff|moderator)s?"
_ROLE = re.compile(rf"(?i)\b(?:\w{{1,40}}_?)?roles?\b|\b{_FLAG}\b")
_OWN_CLAIMS = re.compile(r"auth\.token\.(?:name|picture|email|phone_number|firebase)\b")
_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\(")
_KNOWN_CALLS = {"get", "exists", "getAfter", "existsAfter", "int", "string", "float", "bool"}
_ADMIN_LIST = re.compile(r"(?i)admin|staff|moderator")


class _File:
    """One rules file."""

    def __init__(self, kind: str, path: str, text: str) -> None:
        tokens = rules.tokenize(text)
        self.kind, self.path = kind, path
        self.allows = rules.json_rules(tokens) if kind == "database" else rules.parse(tokens)
        if len(self.allows) > MAX_RULES:
            raise rules.TooComplex
        self.budget = [rules.BUDGET]
        self.places = [_place(allow.scope.segments) for allow in self.allows]
        self.answers: dict[tuple[int, str], Answer] = {}
        self.open_roles: set[str] | None = None

    def doors(self) -> list[Door]:
        named: dict[str, list[tuple[str, ...]]] = {}
        for place in self.places:
            named.setdefault(_name(place), []).append(place)
        doors = []
        for name, places in named.items():
            uses = {command: self._use(set(places), command) for command in USES}
            if self.kind == "database" and name:
                # Leave out what only follows from a rule higher up: that is a door already.
                here = {op for i, p in enumerate(self.places) if p in places
                        for op in self.allows[i].operations}  # fmt: skip
                uses = {c: use for c, use in uses.items() if here & _OPERATIONS[c]} or uses
            thing = f"{_THINGS[self.kind]} {name}" if name else _ALL[self.kind]
            doors += table_doors(thing, uses)
        return doors

    def _use(self, places: set[tuple[str, ...]], command: str) -> Use:
        """Every rule that matches can let people in. Without one, nobody gets in."""
        best = None
        for number, allow in enumerate(self.allows):
            rule = self.places[number]
            if not any(self._covers(rule, place) for place in places):
                continue
            answer = Answer.CERTAIN
            if allow.operations & _OPERATIONS[command]:
                answer = self._answer(number, command)
            own = rule in places
            if best is None or (answer, own) > best[:2]:
                best = (answer, own, allow.line)
        answer, _, line = best or (Answer.CERTAIN, True, 1)
        return Use(answer, self.path, line)

    def _covers(self, rule: tuple[str, ...], place: tuple[str, ...]) -> bool:
        if self.kind == "database":  # a rule also counts for everything below it
            tree, rule = True, rule
        else:
            tree = "=**" in "".join(rule[-1:])
            rule = rule[:-1] if tree else rule
        if len(rule) > len(place) or (not tree and len(rule) != len(place)):
            return False
        return all(r == p or r[0] == "{" for r, p in zip(rule, place, strict=False))

    def _answer(self, number: int, command: str) -> Answer:
        if (number, command) not in self.answers:
            allow = self.allows[number]
            wildcards = {s[1:-1].removesuffix("=**") for s in self.places[number] if s[0] == "{"}
            answer = self._judge(allow.condition, allow.scope, wildcards, command, 0)
            self.answers[number, command] = answer
        return self.answers[number, command]

    def _judge(self, words, scope, wildcards: set[str], command: str, depth: int) -> Answer:
        self.budget[0] -= len(words)
        if self.budget[0] < 0 or depth > rules.MAX_DEPTH:
            raise rules.TooComplex
        if "?" in words:
            return Answer.UNSURE
        for operator, pick in (("||", max), ("&&", min)):
            parts = rules._split(words, operator)
            if len(parts) > 1:
                return pick(self._judge(p, scope, wildcards, command, depth + 1) for p in parts)
        if words[:1] == ["("] and rules._closes_at_end(words, 0):
            return self._judge(words[1:-1], scope, wildcards, command, depth + 1)
        if words[1:2] == ["("] and rules._closes_at_end(words, 1):
            if function := rules._lookup(scope, words[0]):
                names, body = function
                given = rules._split(words[2:-1], ",")
                values = {
                    name: value if len(value) == 1 else ["(", *value, ")"]
                    for name, value in zip(names, given, strict=False)
                }
                body = rules._substitute(body, values, self.budget)
                # The depth also stops functions that call themselves.
                return self._judge(body, scope, wildcards, command, depth + 4)
        return self._atom(rules._join(words), wildcards, command)

    def _atom(self, text: str, wildcards: set[str], command: str) -> Answer:
        """One comparison, such as `request.auth.uid == resource.data.ownerId`."""
        if text == "false":
            return Answer.CERTAIN
        new, old = command == "insert", command in ("update", "delete")
        for pattern, holds in (
            (_NO_OLD, not old),
            (_HAS_OLD, not new),
            (_NO_NEW, command == "delete"),
            (_HAS_NEW, command != "delete"),
        ):
            if pattern.fullmatch(text):
                return Answer.EVERYONE if holds else Answer.CERTAIN
        level = rules._atom([text], set()).level
        if level == rules.EVERYONE and not _CALL.search(text) or level == rules.TEST_MODE:
            return Answer.EVERYONE
        if level == rules.SIGNED_IN or _SIGNED_IN.fullmatch(text):
            return Answer.ACCOUNT
        if any(name not in _KNOWN_CALLS for name in _CALL.findall(text)):
            return Answer.UNSURE
        if not _ABOUT_WHO.search(text):  # `resource.data.published == true`
            looks_up = re.search(r"\b(?:get|exists)(?:After)?\(|\broot\.", text)
            return Answer.UNSURE if looks_up else Answer.EVERYONE
        if text.startswith("!") or re.search(r"[<>]", text):
            return Answer.UNSURE
        if "!=" in text:
            return Answer.ACCOUNT if re.search(_UID, text) else Answer.UNSURE
        return self._who(text, wildcards, command)

    def _who(self, text: str, wildcards: set[str], command: str) -> Answer:
        about_row = bool(
            _OLD_DATA.search(re.sub(r"\b(?:get|exists)(?:After)?\(|\broot\.", "", text))
        )
        about_row |= any(re.search(rf"(?<!\w){re.escape(w)}(?!\w)", text) for w in wildcards)
        collection = _looked_up(text)
        if collection is not None:
            if about_row:
                return Answer.OWN  # the boss of one team is somebody with an ordinary account
            return self._role(text, collection)
        if about_row:
            return Answer.OWN if re.search(r"==|\bin\b|\.has", text) else Answer.UNSURE
        if re.search(rf"query\.equalTo=={_UID}|{_UID}==query\.equalTo", text):
            return Answer.OWN  # the app may only ask for its own rows
        if _NEW_DATA.search(text) or "request.resource." in text:
            # People can write their own id into somebody else's document.
            return {"insert": Answer.OWN, "update": Answer.ACCOUNT}.get(command, Answer.UNSURE)
        if "auth.token" in text and not _OWN_CLAIMS.search(text):
            return self._role(text, None)  # the server sets such a claim
        values = _STRING.findall(text)
        exact = "==" in text or re.search(r" ?in ?\[", text)
        return Answer.CERTAIN if values and exact and ".matches(" not in text else Answer.UNSURE

    def _role(self, text: str, collection: str | None) -> Answer:
        """Is this a role that only the owner can give?"""
        after = text.rpartition(")).")[2] if collection is not None else text
        if collection is not None and "users/" in text and "/role" in text:
            after = text
        values = [a or b for a, b in _STRING.findall(after)]
        in_list = collection is not None and _ADMIN_LIST.search(collection)
        if not in_list:
            if re.match(r"exists(?:After)?\(", text) and collection in ("users", "profiles"):
                return Answer.ACCOUNT
            if not _ROLE.search(after) or "false" in after:
                return Answer.UNSURE
            if any(value.lower() in _ORDINARY_ROLES for value in values):
                return Answer.ACCOUNT
        if collection is None:
            return Answer.CERTAIN
        return Answer.UNSURE if collection in self._roles_people_can_write() else Answer.CERTAIN

    def _roles_people_can_write(self) -> set[str]:
        """Collections in which people can write their own document, with any role in it."""
        if self.open_roles is None:
            self.open_roles = set()
            for number, allow in enumerate(self.allows):
                if not allow.operations & {"write", "create", "update"}:
                    continue
                place = self.places[number]
                wildcards = {s[1:-1] for s in place if s[0] == "{"}
                verdict = rules.judge(allow.condition, allow.scope, wildcards, self.budget)
                admins = _ROLE.search(verdict.words) and not verdict.owner
                field = any(s[0] != "{" for s in place[2:]) and not _ROLE.search(place[-1])
                if verdict.level != rules.NEVER and not verdict.guard and not admins and not field:
                    self.open_roles.add(place[0] if place else "")
        return self.open_roles


def _place(segments: tuple[str, ...]) -> tuple[str, ...]:
    """Without `/databases/{database}/documents`, which every rule starts with."""
    for first, last in _PREFIXES:
        if segments[:1] == (first,) and segments[2:3] == (last,):
            return segments[3:]
    return segments


def _name(place: tuple[str, ...]) -> str:
    """`groups/chat` for /groups/{groupId}/chat/{messageId}"""
    return "/".join(segment for segment in place if segment[0] != "{")


def _looked_up(text: str) -> str | None:
    """The collection that `get(/databases/$(db)/documents/users/$(uid))` reads."""
    if found := re.search(r"\b(?:get|exists)(?:After)?\(/databases/[^/]+/documents/([\w-]+)", text):
        return found[1]
    if found := re.search(r"\broot\.child\(['\"]/?([\w-]+)", text):
        return found[1]
    return "" if re.search(r"\b(?:get|exists)(?:After)?\(/|\broot\.", text) else None


def firebase_doors(repo: Repo) -> list[Door]:
    doors = []
    for path, text in sorted(repo.files.items()):
        if kind := _kind(path, text):
            try:
                doors += _File(kind, path, text).doors()
            except rules.TooComplex:
                continue  # not_checked() says so
    return doors
