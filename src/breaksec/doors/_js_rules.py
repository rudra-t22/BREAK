"""Reads the conditions in JavaScript that ask about the address of a request:

    if (OPEN.some((p) => req.path.startsWith(p))) return next();

BREAK knows only a few ways to write this. If any part of a condition or a list is something else,
such as `req.path.slice(4)` or `["/login", ...more]`, it answers "can't tell" instead of a guess.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, NamedTuple

from breaksec.checks.auth._routes import MAX_PARTS, split
from breaksec.checks.auth._t01_code import parse
from breaksec.doors._js_address import Entry, pattern_in, text_in
from breaksec.doors._js_code import Span, split_on

if TYPE_CHECKING:
    from breaksec.doors._js_checks import Scope

UNREAD = "unread"  # it is about the address, but BREAK can't tell how
MATCHER = "matcher"  # createRouteMatcher() of Clerk has patterns of its own


class Rule(NamedTuple):
    """The condition is true for these addresses."""

    kind: str  # which address it looks at: see _KINDS
    entries: tuple[Entry | None, ...]  # None: one that BREAK can't read
    negated: bool = False


_REQUEST = r"(?:req(?:uest)?|(?:c|ctx|context)\.req(?:uest)?|ctx)"
# "rest": in Express without the part where the router is mounted. "query": with ?a=1 behind it,
# "url": made from the whole address, so nothing has decoded it.
_KINDS = [
    (re.compile(rf"{_REQUEST}\.path"), "rest"),
    (re.compile(rf"{_REQUEST}(?:\.raw)?\.url"), "rest query"),
    (re.compile(rf"{_REQUEST}\.originalUrl"), "full query"),
    (re.compile(rf"(?:{_REQUEST}\.)?nextUrl(?:\.clone\(\))?\.pathname"), "full"),
    (
        re.compile(
            rf"new URL\(\s*{_REQUEST}(?:\.raw)?\.url\s*(?:,[^()]{{0,100}}(?:\(\))?)?\)\.pathname"
        ),
        "rest url",
    ),
]
_CHANGED = re.compile(  # req.path.slice(4), decodeURI(req.path)
    rf"(?:{'|'.join(kind.pattern for kind, _ in _KINDS)})\s*(?:\.\s*(?!(?:startsWith|endsWith"
    r"|includes|match|indexOf|search)\b)\w|\[|\+)|[\w.]*(?:decodeURI|normalize)\w*\([^()]*\b(?:path|url)"
)
_ONE_NAME = re.compile(r"([A-Za-z_$][\w$]*)((?:\.\w+)?)")
_CAST = re.compile(r"\s+as\s+(?:string|const)\s*$|!+$")
_METHOD = re.compile(r"\s*\.\s*(\w+)\s*$")
_ON_ADDRESS = {"startsWith": "^@", "includes": "@", "match": "/"}  # req.path.startsWith("/x")
_ON_RULE = {"includes": "[]", "has": "[]", "test": "/"}  # OPEN.includes(req.path)
_EACH = re.compile(r"\(?\s*([\w$]+)\s*(?::[^()=]{1,60})?\)?\s*=>\s*(?!\{)")  # (p) =>
_DECLARED = re.compile(r"\s*(?:export\s+)?(?:const|(let|var))\s[^=]{0,300}=\s*")
_WRAPPED = re.compile(
    r"(?:new\s+Set(?:<[^<>()]{0,40}>)?|Object\.freeze|createRouteMatcher)\s*(?=\()"
)
_AFTER_LIST = re.compile(r"\s*(?:as\s+const|as\s+(?:readonly\s+)?\w+\[\])?[\s;]*")
_MAX_ENTRIES = 300  # real lists have less than 50
_SIGNS = ("===", "!==", "==", "!=")


def address_of(scope: Scope, text: str, deep: int = 0) -> str:
    """Which address of the request this value is (see _KINDS), or "" if it is none"""
    text = _CAST.sub("", text.replace("?.", ".").strip())
    if text.endswith(".toLowerCase()"):
        kind = address_of(scope, text.removesuffix(".toLowerCase()"), deep)
        return f"{kind} lower" if kind else ""
    for pattern, kind in _KINDS:
        if pattern.fullmatch(text):
            return kind
    name = _ONE_NAME.fullmatch(text)
    if not name or deep > 4:
        return UNREAD if _CHANGED.match(text) else ""
    known = [g for g in scope.given if g.startswith(f"@{name[1]}:")]
    if known and not name[2]:
        return known[0].partition(":")[2]
    kind = ""
    if value := scope.value(name[1]):
        made, left = scope.code[slice(*value)][:300].rstrip(), scope.values[name[1]][1]
        if left[0] == "{":  # const { pathname: at } = req.nextUrl
            renamed = re.search(rf"(\w+)\s*:\s*{re.escape(name[1])}\b", left)
            made += f".{renamed[1] if renamed else name[1]}"
        kind = address_of(scope, made + name[2], deep + 1)
        if kind and name[1] in scope.later:  # it gets another value
            return UNREAD
    return kind or (UNREAD if name[1] in ("path", "pathname") and not name[2] else "")


def read(scope: Scope, start: int, end: int) -> Rule | None:
    """What a condition says about the address. None: BREAK can't tell."""
    bare, pairs, negated = scope.bare, scope.source.pairs, False
    while start < end:
        if bare[start].isspace():
            start += 1
        elif bare[end - 1].isspace():
            end -= 1
        elif bare[start] == "(" and pairs.get(start) == end - 1:
            start, end = start + 1, end - 1
        elif bare[start] == "!" and not re.search(r"==|&&|\|\|", _outside(scope, start, end)):
            start, negated = start + 1, not negated
        else:
            break
    parts = split_on(scope.source, start, end, "||")
    if len(parts) > 1:
        rules = [read(scope, *part) for part in parts]
        if any(rule and rule.kind == UNREAD for rule in rules):
            return Rule(UNREAD, ())
        if not all(rules) or len({rule.kind for rule in rules}) > 1:
            return None
        if any(rule.negated for rule in rules):
            return None
        entries = tuple(entry for rule in rules for entry in rule.entries)
        if len(entries) > _MAX_ENTRIES:
            return Rule(UNREAD, ())
        return Rule(rules[0].kind, entries, negated)
    if len(split_on(scope.source, start, end, "&&")) > 1:
        return None
    found = _form(scope, start, end)
    if found:
        kind, shape, other, unequal = found
        codes = listed(scope, *other) if shape == "[]" else [_one(scope, *other)]
        shape = "^@$" if shape == "[]" else shape
        return Rule(kind, tuple(_entry(code, shape) for code in codes), negated ^ unequal)
    return _with_callback(scope, start, end, negated) or _matcher(scope, start, end, negated)


def _outside(scope: Scope, start: int, end: int) -> str:
    """The code that isn't between brackets"""
    found, at = [], start
    while (opener := scope.bare.find("(", at, end)) >= 0:
        found.append(scope.bare[at:opener])
        at = max(scope.source.pairs.get(opener, end), opener) + 1
    return " ".join([*found, scope.bare[at:end]])


def _form(scope: Scope, start: int, end: int) -> tuple[str, str, Span, bool] | None:
    """(which address, the form of the pattern, where its text or list is, is it `!==`) of a
    comparison. In the form, @ stands for the text; "/" is a pattern and "[]" a list."""
    code, source = scope.code, scope.source
    while start < end and scope.bare[end - 1].isspace():
        end -= 1
    while start < end and scope.bare[start].isspace():
        start += 1
    for sign in _SIGNS:
        halves = split_on(source, start, end, sign)
        if len(halves) == 2:
            for one, other in (halves, halves[::-1]):
                if kind := address_of(scope, code[slice(*one)]):
                    return kind, "^@$", other, sign[0] == "!"
            return None
        if len(halves) > 2:
            return None
    called = _call(scope, start, end)
    if not called:
        return None
    holder, method, value = called
    if kind := address_of(scope, code[slice(*holder)]):
        shape = _ON_ADDRESS.get(method)
        return (kind, shape, value, False) if shape else None
    kind, shape = address_of(scope, code[slice(*value)]), _ON_RULE.get(method)
    return (kind, shape, holder, False) if kind and shape else None


def _call(scope: Scope, start: int, end: int) -> tuple[Span, str, Span] | None:
    """(holder, method, the only value) of `holder.method(value)`"""
    opener = scope.source.pairs.get(end - 1, -1)
    if scope.bare[end - 1 : end] != ")" or opener <= start:
        return None
    method, values = _METHOD.search(scope.bare, start, opener), split(scope.source, opener)
    if not method or len(values) != 1:
        return None
    before = method.start() - scope.bare.endswith("?", start, method.start())
    return (start, before), method[1], values[0]


def _with_callback(scope: Scope, start: int, end: int, negated: bool) -> Rule | None:
    """OPEN.some((p) => req.path === p || req.path.startsWith(`${p}/`))"""
    called = _call(scope, start, end)
    if not called or called[1] not in ("some", "find"):
        return None
    holder, _, (begin, stop) = called
    each = _EACH.match(scope.bare, begin, stop)
    if not each:
        return None
    kinds, forms = set(), []
    for part in split_on(scope.source, each.end(), stop, "||"):
        found = _form(scope, *part)
        if not found or found[3] or found[1] == "[]":
            return None
        kind, shape, other, _ = found
        name, text = re.escape(each[1]), scope.code[slice(*other)].strip()
        more = re.fullmatch(
            rf"{name}(?:\s*\+\s*([\"'][^\"']*[\"']))?|`\$\{{{name}\}}([^`$]*)`", text
        )
        if not more or shape == "/" and text != each[1]:
            return None
        behind = text_in(more[1]) if more[1] else more[2] or ""
        kinds.add(kind)
        forms.append(shape.replace("@", f"@{re.escape(behind)}"))
    if len(kinds) != 1:
        return None
    entries = [_entry(code, form) for code in listed(scope, *holder) for form in forms]
    return Rule(kinds.pop(), tuple(entries), negated)


def _matcher(scope: Scope, start: int, end: int, negated: bool) -> Rule | None:
    """isOpen(req), where isOpen = createRouteMatcher(["/login(.*)"])"""
    name = re.compile(r"([\w$]+)\s*\(").match(scope.bare, start, end)
    if not name or scope.source.pairs.get(name.end() - 1) != end - 1:
        return None
    if not (made := _declared(scope, name[1])) or "createRouteMatcher" not in made[0].bare:
        return None
    if not made[0].bare.startswith("createRouteMatcher", made[1]):
        return None
    texts = [text_in(code) for code in listed(scope, start, name.end() - 1)]
    return Rule(MATCHER, tuple(None if t is None else Entry(t) for t in texts), negated)


def _entry(code: str, shape: str) -> Entry | None:
    if shape == "/":
        return pattern_in(code)
    text = text_in(code)
    return None if text is None else Entry(shape.replace("@", re.escape(text)))


def _declared(scope: Scope, name: str) -> tuple | None:
    """(the file, where the value of this constant starts, where it ends)"""
    for file, start, end in scope.checks.declared(scope.path, name)[:1]:
        source = parse(scope.checks.repo.files[file])
        made = _DECLARED.match(source.bare, start, end)
        if made and not made[1]:
            return source, made.end(), end
    return None


def _made(scope: Scope, start: int, end: int) -> tuple | None:
    """The same for a value: the code itself, or what its name stands for"""
    name = scope.code[start:end].strip()
    if not _ONE_NAME.fullmatch(name):
        return scope.source, start, end
    value = scope.value(name)
    if "." in name or name in scope.later or not value and name in scope.parameters:
        return None
    if value and scope.values[name][1] != name:
        return None
    found = (scope.source, *value) if value else _declared(scope, name)
    grows = re.compile(
        rf"(?<![\w.$]){re.escape(name)}\s*(?:\.\s*(?:push|unshift|add|splice)\s*\(|\[)"
    )
    if not found or grows.search(scope.bare) or grows.search(found[0].bare):
        return None
    return found


def _one(scope: Scope, start: int, end: int) -> str:
    """The code of a text or a pattern"""
    fixed = scope.fixed(scope.code[start:end])
    if fixed is not None:
        return fixed
    made = _made(scope, start, end)
    text = made[0].code[made[1] : made[2]].strip("; \n") if made else ""
    return re.sub(r"\s+as\s+const$", "", text)


def listed(scope: Scope, start: int, end: int) -> list[str]:
    """The code of each value in a list. "" stands for something that BREAK can't read."""
    fixed = scope.fixed(scope.code[start:end])
    if fixed is not None:  # a parameter that the caller of this function fixed: no other signs
        return re.findall(r"\"[^\"]*\"|'[^']*'", fixed) if fixed[:1] == "[" else [fixed]
    if not (made := _made(scope, start, end)):
        return [""]
    source, start, end = made
    while wrapped := _WRAPPED.match(source.bare, start, end):
        closer = source.pairs.get(wrapped.end(), 0)
        if source.bare[closer + 1 : end].strip("; \n"):
            return [""]
        start, end = wrapped.end() + 1, closer
        while source.bare[start : start + 1].isspace():
            start += 1
    if source.bare[start : start + 1] != "[":
        return [source.code[start:end].strip("; \n")]
    closer = source.pairs.get(start, 0)
    if not _AFTER_LIST.fullmatch(source.bare, closer + 1, max(end, closer + 1)):
        return [""]
    parts = split(source, start)
    return [source.code[a:b].strip() for a, b in parts] + [""] * (len(parts) >= MAX_PARTS)
