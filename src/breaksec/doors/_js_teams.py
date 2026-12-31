"""A member of which team? And does the door only touch things of that same team?

    const row = await db.member.findFirst({ where: { teamId: body.teamId, userId: user.id } });
    if (!row) return refuse();
    await db.project.delete({ where: { id: body.projectId } });

Here everybody can name their own team, and then delete a project of another one. So BREAK asks
where each value comes from, and gives it one name, however the code calls it: "body.teamId".
Membership only counts if the thing that the door changes (or shows) is tied to the same team.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from itertools import islice
from typing import TYPE_CHECKING

from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import parse
from breaksec.doors._js_code import Span, expression_end, split_on

if TYPE_CHECKING:
    from breaksec.doors._js_checks import Place, Scope

_SIGNS = ("===", "!==", "==", "!=")
UNREAD = "?"  # a value of which BREAK can't tell where it comes from

_AWAITED = re.compile(
    r"(?<![\w$])\(\s*await\s+([\w$.]{1,80}(?:\(\s*\))?)\s*\)"
)  # (await params).id
_CONVERTED = re.compile(  # Number(id), z.string().parse(id)
    r"(?:Number|String|BigInt|parseInt|decodeURIComponent|(?:new\s+)?(?:\w+\.)*ObjectId"
    r")\(\s*(.{1,300}?)\s*(?:,\s*\d+)?\s*\)"
    r"|.{1,400}\.(?:parse|safeParse|parseAsync|validate)\(\s*([^()]{1,200}(?:\(\s*\))?)\s*\)",
    re.S,
)
_PLAIN_END = re.compile(r"(?:!|\.(?:toString|trim)\(\)|\s+as\s+[\w.]+)$")
_STEP = r"\s*\??\.\s*[\w$]+|\[[\"']?[\w-]+[\"']?\]|\(\s*(?:[\"'][^\"'\n]{0,80}[\"'])?\s*\)|!(?!=)"
_VALUE = re.compile(
    rf"(?:\(\s*await\s+[\w$.]+(?:\(\s*\))?\s*\)|(?<![\w.$])[A-Za-z_$][\w$]*)(?:{_STEP}){{0,8}}"
)
_LOOKS_UP = re.compile(r"(?i)(?:find|get|load|fetch|select|look_?up|query|one|by_?id)\w{0,30}[(`<]")
_WHOLE = {"body", "params", "query", "headers", "cookies", "given req", "given request", "given c"}
_LAST_STEP = re.compile(r"\s*\??\.\s*[\w$]+$|^[\w$]+$")
_FILLED_IN = re.compile(r"\$\{([^{}`]{1,200})\}")
_FIELD = re.compile(r"\[[\"']?([\w-]+)[\"']?\]|\.get\([\"']([^\"']+)[\"']\)")
_PATH = re.compile(r"([A-Za-z_$][\w$]*)((?:\.[\w$-]+)*)")
_REQUEST = r"(?:req(?:uest)?|(?:c|ctx|context|event)(?:\.req(?:uest)?)?|props)"
_SENT = [  # what the caller of the app sends, and the one name for it
    (re.compile(rf"{_REQUEST}\.(?:json|formData|valid)\((?:[\"']\w+[\"'])?\)"), "body"),
    (re.compile(rf"{_REQUEST}\.(?:param|query|header)\([\"']([\w-]+)[\"']\)"), ""),
    (re.compile(r"req(?:uest)?\.get\([\"']([\w-]+)[\"']\)"), ""),
    (re.compile(rf"(?:{_REQUEST}\.)?(?:nextUrl\.)?searchParams\b"), "query"),
    (re.compile(rf"{_REQUEST}\.(params|body|query|headers|cookies)\b"), ""),
    (re.compile(r"(params|cookies)(?:\(\))?(?=\.|$)"), ""),
]
_FROM_SENT = {"param": "params", "query": "query", "header": "headers", "get": "headers"}
# `const { params } = ctx` is the same as ctx.params
_GIVEN_SENT = re.compile(r"given (?:req\w*|c|ctx|context|props|event)\.(?=(?:params|body|query)\b)")
_HOLDERS = ("req", "request", "res.locals", "c", "ctx", "context")
_HANDED_ON = re.compile(
    r"\b(?:req(?:uest)?|res\.locals|ctx|c|context)\.(\w+)\s?=(?![=>])\s*"
    r"|\bc(?:tx|ontext)?\.set\(\s?[\"'](\w+)[\"']\s?,\s*"
)
_NOT_YET = re.compile(  # status: "pending": this row says that they are no member
    r"(?i)[\"'](?:pending|invited|requested|declined|rejected|banned|blocked|removed|left|expired)[\"']"
)
_BUT_NOT = re.compile(r"(?i)(?:\bnot|\bne|neq|!=|<>)[^\w\"']*(?:[\"']?[\w.]+[\"']?\s*,\s*)?$")


def is_no_member(text: str) -> bool:
    """Does this query look for people who are invited, but not members yet?"""
    return any(not _BUT_NOT.search(text[max(m.start() - 40, 0) : m.start()])
               for m in _NOT_YET.finditer(text))  # fmt: skip


def name_of(scope: Scope, text: str, deep: int = 0) -> str:
    """One name for a value: "params.id", "body.teamId", "row 120.teamId" for a field of something
    that was looked up there, "given id" for a parameter. "" if BREAK can't tell."""
    if text not in scope.names:
        scope.names[text] = ""  # in case a value names itself
        scope.names[text] = _GIVEN_SENT.sub("", _name_of(scope, text, deep))
    return scope.names[text]


def _name_of(scope: Scope, text: str, deep: int) -> str:
    text = _AWAITED.sub(r"\1", text.strip()[:600]).replace("?.", ".")
    text = re.sub(r"^await\s+", "", text)
    for _ in range(4):
        text = _PLAIN_END.sub("", text.strip())
        if inner := _CONVERTED.fullmatch(text):
            text = re.sub(r"^await\s+", "", inner[1] or inner[2])
        elif filled := re.fullmatch(r"`\$\{([^{}`]+)\}`", text):
            text = filled[1]
    text = re.sub(r"\s", "", text).replace("!", "")
    for pattern, root in _SENT:
        if found := pattern.match(text):
            if "(" in found[0] and not root and found.lastindex and "." in found[0]:
                kind = re.search(r"\.(\w+)\(", found[0])
                name = f"{_FROM_SENT[kind[1]]}.{found[1]}" if kind else found[1]
            else:
                name = root or found[1]
            rest = _FIELD.sub(lambda m: f".{m[1] or m[2]}", text[found.end() :])
            known = scope.value(text.partition(".")[0])
            if re.fullmatch(r"(?:\.[\w$-]+)*", rest) and not known:
                return name + rest.replace(".data.", ".")
            break
    path = _PATH.fullmatch(re.sub(r"\[\d+\]", "", _FIELD.sub(lambda m: f".{m[1] or m[2]}", text)))
    if not path or deep > 5:
        return ""
    root, rest = path.groups()
    value = scope.value(root)
    if not value:
        return f"{'given' if root in scope.parameters else 'fixed'} {root}{rest}"
    row = f"row {scope.path} {value[0]}"
    if root in scope.later:
        return f"{row} {root}{rest}"
    left = scope.values[root][1]
    if left[0] == "{":
        renamed = re.search(rf"(\w+)\s*:\s*{re.escape(root)}\b", left)
        rest = f".{renamed[1] if renamed else root}{rest}"
    made = name_of(scope, scope.code[slice(*value)], deep + 1)
    return ((made or row) + rest).replace("body.data.", "body.")


def values_in(scope: Scope, start: int, end: int, visitor: bool = True) -> set[str]:
    """The names of all values in this code, without the names of fields and functions. `visitor`:
    also the id of who is asking, which says nothing about a team"""
    code, found = scope.code, set()
    texts: list[Span] = []
    for match in islice(_VALUE.finditer(code, start, end), 300):
        text, after = match[0], code[match.end() : match.end() + 20].lstrip()[:1]
        in_text = scope.bare[match.start()].isspace()
        in_text = in_text and "${" not in code[max(match.start() - 3, 0) : match.start()]
        before = code[max(match.start() - 60, scope.start) : match.start()]
        if after == ":" or in_text or _BUT_NOT.search(before):
            continue
        if not visitor and scope.is_who(*match.span()):
            continue
        holder = _LAST_STEP.sub("", text) if after == "(" else text
        name = name_of(scope, holder)
        if name and (holder == text or name.startswith("row ")):  # rows.map(), but not db.find()
            found.add(name)
            value = scope.value(text)
            texts += [value] if value and code[value[0]] == "`" else []
    for begin, stop in texts[:20]:  # const file = `${teamId}/logo.png`
        found |= {name_of(scope, m[1]) for m in _FILLED_IN.finditer(code, begin, stop)}
    return {name for name in found if name and not name.startswith("fixed ")}


def is_tied(name: str, team: Iterable[str]) -> bool:
    """Is this value the team, or a field of something that belongs to it?"""
    return name != UNREAD and any(
        name == known or name.startswith((f"{known}.", f"{known} ")) for known in team
    )


def team_of(scope: Scope, texts: list[str], row: int | None = None) -> frozenset[str] | None:
    """All names that stand for the team of a membership. `texts`: how the query names it, and
    `row`: where the query is. None: it is always the same team, and not one that somebody names."""
    names = {name_of(scope, text) or UNREAD for text in texts}
    if names and all(name.startswith("fixed ") for name in names):
        return None
    if UNREAD in names:
        return frozenset([UNREAD])
    names = with_rows(scope, {name for name in names if not name.startswith("fixed ")})
    return names | {f"row {scope.path} {row}"} if row is not None else names


def with_rows(scope: Scope, names: set[str]) -> frozenset[str]:
    """If the team is a field of a row (crate.teamId), then the row and its id belong to it."""
    found, new = set(names), set(names)
    for _ in range(3):  # const ids = team.members.map(...), and team = await find(teamId)
        more = set()
        for name in new:
            row = re.match(r"(row (.+) (\d+))(?:\.|$)", name)
            if row and row[2] == scope.path and scope.start <= int(row[3]) < scope.end:
                at = int(row[3])
                stop = expression_end(scope.source, at, scope.end)
                asked = values_in(scope, at, stop, visitor=False)
                # team.members.map((m) => m.userId)
                known = any(name.startswith("row ") for name in asked) and all(
                    name.startswith(("row ", "given ")) for name in asked
                )
                # Not `const input = check(await req.json())`: the caller chose all of its fields
                if known or _LOOKS_UP.search(scope.code, at, stop) and not asked & _WHOLE:
                    more |= {row[1], *asked}
        new = more - found
        found |= more
    return frozenset(found)


def handed_on(scope: Scope, team: frozenset[str], is_guard: bool) -> frozenset[str]:
    """req.team = team: middleware gives the team, or the row about it, to the next function. That
    one has parameters of its own."""
    found = {name for name in team if not is_guard or not name.startswith("given ")}
    for match in islice(_HANDED_ON.finditer(scope.code, scope.start, scope.end), 50):
        value = scope.code[match.end() : expression_end(scope.source, match.end(), scope.end)]
        if is_tied(name_of(scope, value.rstrip(") ;\n") if match[2] else value), team):
            name = match[1] or match[2]
            found |= {f"given {holder}.{name}" for holder in _HOLDERS}
    return frozenset(found)


def _arguments(scope: Scope, at: int, stop: int, helper: Place) -> list[tuple[str, str]]:
    """(what the parameter is called in the helper, the name of the value here) of a call"""
    other = parse(scope.checks.repo.files[helper[0]])
    opener, first = scope.bare.find("(", at, stop), other.bare.find("(", helper[1], helper[2])
    if opener < 0 or first < 0:
        return []
    found = []
    for value, parameter in zip(split(scope.source, opener), split(other, first), strict=False):
        fields: dict[str, str] = {}
        if scope.bare[value[0]] == "{":  # f({ team: teamId, id })
            for a, b in split(scope.source, value[0]):
                key, colon, made = scope.code[a:b].partition(":")
                fields[key.strip()] = name_of(scope, made if colon else key) or UNREAD
        text = other.code[slice(*parameter)]
        whole = "" if fields else name_of(scope, scope.code[slice(*value)]) or UNREAD
        if text.startswith("{"):  # function f({ team, id: crate })
            for part in text[1:].partition("}")[0].split(","):
                field, _, renamed = (word.strip() for word in part.partition("=")[0].partition(":"))
                known = fields.get(field, UNREAD) if fields else f"{whole}.{field}"
                found.append((f"given {renamed or field}", known))
        elif name := re.match(r"[\w$]+", text):
            found += [(f"given {name[0]}.{field}", known) for field, known in fields.items()]
            found += [(f"given {name[0]}", whole)] if whole else []
    return found


def seen_by_helper(
    scope: Scope, at: int, stop: int, helper: Place, team: frozenset[str]
) -> frozenset[str]:
    """What the team is called in a helper that we call: wipe(teamId, id)"""
    found = {name for name in team if not name.startswith("given ")}
    for inside, here in _arguments(scope, at, stop, helper):
        if is_tied(here, team):
            found.add(inside)
        found |= {inside + name[len(here) :] for name in team if name.startswith(f"{here}.")}
    return frozenset(found)


def seen_by_caller(
    scope: Scope, at: int, stop: int, helper: Place, team: frozenset[str]
) -> frozenset[str] | None:
    """What the team that a helper checked is called here: needMember(teamId, user)"""
    found = {name for name in team if not name.startswith("given ")}
    given = team - found
    arguments = _arguments(scope, at, stop, helper)
    for name in given:
        for inside, here in arguments:
            if is_tied(name, [inside]):
                found.add(here + name[len(inside) :])
    chosen = {name for name in found if not name.startswith(("row ", "fixed "))}
    if any(name.startswith("fixed ") for name in found) and not chosen:
        return None
    return with_rows(scope, {name for name in found if not name.startswith("fixed ")})


def compared_with(scope: Scope, team: frozenset[str]) -> frozenset[str]:
    """if (crate.teamId !== teamId) refuse(): now this crate belongs to the team too"""
    found = set(team)
    parts = [part for condition, _, _ in scope.ifs for part in scope.parts(condition)]
    for part in parts:
        halves = next((h for s in _SIGNS if len(h := split_on(scope.source, *part, s)) == 2), [])
        names = [name_of(scope, scope.code[slice(*half)]) for half in halves]
        for one, other in (names, names[::-1]) if halves else ():
            if is_tied(one, team) and re.match(r"row .+ \d+\.", other):
                found |= with_rows(scope, {other})
    return frozenset(found)


def looked_up(scope: Scope, span: Span, team: frozenset[str]) -> frozenset[str]:
    """const crate = await find({ id, teamId }); if (!crate) refuse(): its id is right as well"""
    found = set(team)
    for name, value in scope.spans:
        if value[0] <= span[0] < value[1]:
            found.add(f"row {scope.path} {value[0]}")
            asked = re.compile(rf"(?<![\w.$]){re.escape(name)}(?![\w$])")
            if any(asked.search(scope.bare, *condition) for condition, _, _ in scope.ifs):
                found |= values_in(scope, *span, visitor=False)
    return frozenset(found)
