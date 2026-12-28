"""Read Firebase rules files and decide, for each `allow`, who gets through.

Firestore and Storage rules share one small language; database.rules.json is JSON with a
condition in each ".read" and ".write". Nothing here is run: the text is cut into words
and followed. Every loop and every expansion has a limit, because the file may be hostile.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import NamedTuple

MAX_CHARS = 200_000  # per file, far above any real rules file
MAX_NESTING = 32  # blocks inside blocks
MAX_CALLS = 8  # functions calling functions
MAX_DEPTH = 40  # brackets and calls inside one condition
BUDGET = 200_000  # words looked at in all conditions of one file

# How open a condition is. A higher number lets more people through.
NEVER, RULE, SIGNED_IN, TEST_MODE, EVERYONE = range(5)

_TOKEN = re.compile(
    r"(?P<skip>\s+|//[^\n]*|/\*(?s:.*?)(?:\*/|\Z))"
    r"|(?P<string>'(?:[^'\\\n]|\\.)*'?|\"(?:[^\"\\\n]|\\.)*\"?)"
    r"|(?P<path>(?:/(?:\$\([^()\n]{0,200}\)|\{[^{}\n/]{0,80}\}|[\w\-.~@%$]+))+)"
    r"|(?P<word>\w+)|&&|\|\||==|!=|<=|>=|."
)


class TooComplex(Exception):
    """The file is bigger or more tangled than BREAK is willing to follow."""


class Token(NamedTuple):
    text: str
    line: int


def tokenize(text: str) -> list[Token]:
    if len(text) > MAX_CHARS:
        raise TooComplex
    tokens, line = [], 1
    for match in _TOKEN.finditer(text):
        if match.lastgroup != "skip":
            tokens.append(Token(match[0], line))
        line += match[0].count("\n")
    return tokens


@dataclass
class Scope:
    """A `match` or `service` block: its path, and the functions defined in it."""

    segments: tuple[str, ...] = ()
    parent: Scope | None = None
    depth: int = 0
    functions: dict[str, tuple[list[str], list[str]]] = field(default_factory=dict)


@dataclass
class Allow:
    line: int
    operations: set[str]
    condition: list[str]
    scope: Scope


class Verdict(NamedTuple):
    level: int
    owner: bool = False  # lets the owner of the document in without checking the fields
    guard: bool = False  # limits which fields may be written
    words: str = ""  # the whole condition, with functions written out


def _until(tokens: list[Token], i: int, stops: tuple[str, ...]) -> int:
    """The position of the first stop word that is not inside brackets."""
    depth = 0
    while i < len(tokens):
        word = tokens[i].text
        if depth <= 0 and word in stops:
            break
        depth += (word in ("(", "[", "{")) - (word in (")", "]", "}"))
        i += 1
    return i


def _function(words: list[str], budget: list[int]) -> tuple[list[str], list[str]]:
    """Parameters and result of `( a, b ) { let c = ...; return ...; }`."""
    close = words.index(")") if ")" in words else 0
    params = [w for w in words[1:close] if w != ","]
    lets: dict[str, list[str]] = {}
    result: list[str] = []
    statement: list[str] = []
    for word in [*words[close + 2 : -1], ";"]:
        if word != ";":
            statement.append(word)
            continue
        if statement[:1] == ["let"] and len(statement) > 3:
            lets[statement[1]] = ["(", *_substitute(statement[3:], lets, budget), ")"]
        elif statement[:1] == ["return"]:
            result = _substitute(statement[1:], lets, budget)
        statement = []
    return params, result


def _substitute(words: list[str], values: dict, budget: list[int]) -> list[str]:
    # Count first: replacing names by long values can grow without bound.
    budget[0] -= sum(len(values[w]) if w in values else 1 for w in words)
    if budget[0] < 0:
        raise TooComplex
    return [new for w in words for new in values.get(w, (w,))]


def parse(tokens: list[Token]) -> list[Allow]:
    """Every `allow` statement of a Firestore or Storage rules file."""
    allows: list[Allow] = []
    scope = Scope()
    budget = [BUDGET]
    i = 0
    while i < len(tokens):
        word = tokens[i].text
        following = tokens[i + 1].text if i + 1 < len(tokens) else ""
        if word == "allow":
            end = _until(tokens, i + 1, (":", ";", "}"))
            operations = {t.text for t in tokens[i + 1 : end]} - {","}
            condition = ["true"]  # `allow read;` has no condition at all
            line = tokens[i].line
            if end < len(tokens) and tokens[end].text == ":":
                start = end + 2  # skip ":" and "if"
                end = _until(tokens, start, (";", "}", "allow", "match", "function"))
                condition = [t.text for t in tokens[start:end]]
            allows.append(Allow(line, operations, condition, scope))
            i = end
            continue
        if word == "function":
            brace = _until(tokens, i + 2, ("{", ";"))
            end = _until(tokens, brace + 1, ("}",))
            scope.functions[following] = _function(
                [t.text for t in tokens[i + 2 : end + 1]], budget
            )
            i = end + 1
            continue
        if word in ("{", "match", "service"):
            path = following if word == "match" else ""
            if word != "{":
                i = _until(tokens, i + 1, ("{",))
            if scope.depth >= MAX_NESTING:
                raise TooComplex
            segments = scope.segments + tuple(s for s in path.split("/") if s)
            scope = Scope(segments, scope, scope.depth + 1)
        elif word == "}" and scope.parent:
            scope = scope.parent
        i += 1
    return allows


def _split(words: list[str], operator: str) -> list[list[str]]:
    parts, depth, start = [], 0, 0
    for i, word in enumerate(words):
        depth += (word in ("(", "[")) - (word in (")", "]"))
        if depth == 0 and word == operator:
            parts.append(words[start:i])
            start = i + 1
    return [*parts, words[start:]]


def _closes_at_end(words: list[str], opening: int) -> bool:
    depth = 0
    for i in range(opening, len(words)):
        depth += (words[i] == "(") - (words[i] == ")")
        if depth == 0:
            return i == len(words) - 1
    return False


def _lookup(scope: Scope | None, name: str) -> tuple[list[str], list[str]] | None:
    while scope:
        if name in scope.functions:
            return scope.functions[name]
        scope = scope.parent
    return None


_SIGNED_IN = re.compile(
    r"(request\.)?auth(\.uid)?!=null|null!=(request\.)?auth(\.uid)?"
    r"|request\.auth\.token\.email_verified(==true)?"
)
_TEST_MODE = re.compile(
    r"request\.time<=?timestamp\.\w+\(.*\)|timestamp\.\w+\(.*\)>=?request\.time|now<=?\d+|\d+>=?now"
)
_ALWAYS = re.compile(r"true|1==1|(request\.)?auth==null")
# Checks on what is sent, such as its size. They don't limit who may send it.
_ABOUT_NEW_DATA = re.compile(r"request\.resource|request\.method|newData")
_ABOUT_WHO = re.compile(r"auth|get\(|exists\(|root\.|(?<!request\.)\bresource\b|(?<![\w.])data\.")
_GUARD = re.compile(r"hasOnly|affectedKeys|\brole\b|\broles\b|isAdmin|is_admin")


def _join(words: list[str]) -> str:
    text = ""
    for word in words:
        space = text[-1:].isalnum() and word[:1].isalnum()
        text += " " + word if space else word
    return text


def _atom(words: list[str], wildcards: set[str]) -> Verdict:
    text = _join(words)
    if text == "false":
        level = NEVER
    elif _ALWAYS.fullmatch(text):
        level = EVERYONE
    elif _SIGNED_IN.fullmatch(text):
        level = SIGNED_IN
    elif _TEST_MODE.fullmatch(text):
        level = TEST_MODE
    elif _ABOUT_NEW_DATA.search(text) and not _ABOUT_WHO.search(text):
        level = EVERYONE
    else:
        level = RULE
    owner = "request.auth.uid" in text or "auth.uid" in text
    owner = owner and "==" in words and not wildcards.isdisjoint(words)
    return Verdict(level, owner, bool(_GUARD.search(text)), text)


def judge(
    words: list[str], scope: Scope | None, wildcards: set[str], budget: list[int], depth=0, calls=0
) -> Verdict:
    """Who gets through this condition?"""
    budget[0] -= len(words)
    if budget[0] < 0 or depth > MAX_DEPTH:
        raise TooComplex
    for operator, pick in (("||", max), ("&&", min)):
        parts = _split(words, operator)
        if len(parts) == 1:
            continue
        found = [judge(p, scope, wildcards, budget, depth + 1, calls) for p in parts]
        level = pick(v.level for v in found)
        text = operator.join(v.words for v in found)
        if operator == "&&":
            owner, guard = any(v.owner for v in found), any(v.guard for v in found)
        else:  # one way in without a guard is enough
            owner = any(v.owner and not v.guard for v in found)
            guard = not owner and all(v.guard for v in found)
        return Verdict(level, owner, guard, text)
    if words[:1] == ["("] and _closes_at_end(words, 0):
        return judge(words[1:-1], scope, wildcards, budget, depth + 1, calls)
    if words[1:2] == ["("] and _closes_at_end(words, 1) and calls < MAX_CALLS:
        function = _lookup(scope, words[0])
        if function:
            params, body = function
            args = _split(words[2:-1], ",")
            values = {
                p: a if len(a) == 1 else ["(", *a, ")"] for p, a in zip(params, args, strict=False)
            }
            body = _substitute(body, values, budget)
            return judge(body, scope, wildcards, budget, depth + 1, calls + 1)
    return _atom(words, wildcards)


def json_rules(tokens: list[Token]) -> list[Allow]:
    """The ".read" and ".write" entries of a Realtime Database rules file."""
    allows: list[Allow] = []
    keys: list[str] = []
    key = ""
    for i, token in enumerate(tokens):
        word = token.text
        if word == "{":
            if len(keys) >= MAX_NESTING:
                raise TooComplex
            keys.append(key)
        elif word == "}" and keys:
            keys.pop()
        elif word.startswith('"') and i + 2 < len(tokens) and tokens[i + 1].text == ":":
            key = word.strip('"')
            if key not in (".read", ".write"):
                continue
            value = tokens[i + 2].text
            code = value.strip('"').replace("===", "==").replace("!==", "!=")
            condition = [t.text for t in tokenize(code)]
            segments = tuple(f"{{{k[1:]}}}" if k.startswith("$") else k for k in keys)
            segments = tuple(s for s in segments if s and s != "rules")
            allows.append(Allow(token.line, {key[1:]}, condition, Scope(segments)))
    return allows
