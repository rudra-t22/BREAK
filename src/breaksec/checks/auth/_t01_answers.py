"""Code that only tells visitors whether they are an admin themselves does no harm.

export const amIAdmin = createServerFn().handler(async ({ context }) => {
  const { data } = await db.from("user_roles").select("role").eq("user_id", context.userId)...;
  return Boolean(data);
});

Everyone may ask that: the page uses it to show or hide a button. So threat 1 doesn't need a check
here, as long as every answer is a yes or no, and the code does nothing else than read.
"""

from __future__ import annotations

import re
from itertools import islice

from breaksec.checks.auth._t01_access import first_change
from breaksec.checks.auth._t01_code import Source, find_declaration, parse
from breaksec.doors._js_code import expression_end, returned, split_on, trimmed
from breaksec.models import Repo

Span = tuple[int, int]

_CALLED = re.compile(r"(?<![\w$])(?<!function )([\w$]+)\s*(?:<[^<>()]{0,80}>)?(?=\()")
# What may be called: reading a row, asking who is there, and giving the answer
_READS = re.compile(
    r"if|async|function|return|Boolean|String|Number|json|status|end|send|then|catch"
    r"|from|select|eq|in|is|and|or|where|limit|single|maybeSingle|first|lean|exec|equals"
    r"|(?:find|get|fetch|load|current|has|is|require|ensure|check|verify|use)[A-Z]\w*|get|find"
    r"|auth|cookies|headers|cache|rpc|createClient|createServerClient|createServerFn|middleware"
    r"|handler|inputValidator|validator|Error|Response|redirect|notFound|next"
)
_SENDS = re.compile(
    r"(?:\b\w*Response|\b(?:res|reply|c|ctx)(?:\.status\([^()]*\))?)\.(?:json|send)\("
)
_ROLE = re.compile(r"(?i)admin|role|staff|owner|moderator|permission")
_LITERAL = re.compile(r"true|false|null|undefined|\d+")
MAX_DEPTH = 6


def only_says_yes_or_no(repo: Repo, path: str, start: int, end: int, depth: int = 0) -> bool:
    """Does this function only look something up, and answer with yes or no?"""
    source = parse(repo.files[path])
    code, bare = source.code[start:end], source.bare[start:end]
    if depth > 2 or not _ROLE.search(code) or first_change(source, start, end) != end:
        return False
    for name in {match[1] for match in islice(_CALLED.finditer(bare), 200)}:
        if not _READS.fullmatch(name):
            return False
    answers = [
        (start + match.end(), source.pairs.get(start + match.end() - 1, end))
        for match in islice(_SENDS.finditer(bare), 50)
    ]
    answers += [
        place
        for place in _answers(source, start, end)
        if not _SENDS.search(source.bare, *place)
        and not re.match(r"\s*new\s+\w*Response\(\s*null\b", source.bare[slice(*place)])
    ]
    said = [source.code[slice(*place)].strip() for place in answers]
    return any(not _LITERAL.fullmatch(text) for text in said if text) and all(
        _yes_or_no(repo, path, place, start, depth)
        for place in answers
        if source.bare[slice(*place)].strip()
    )


def _answers(source: Source, start: int, end: int) -> list[Span]:
    """Everything that the function gives back. For a server function: what its handler does."""
    handler = re.compile(r"\.handler\(").search(source.bare, start, end)
    begin = handler.end() if handler else start
    route = re.compile(r"=>\s*(?!\s|\{)").search(source.bare, begin, end)
    if route and not re.search(r"\breturn\b", source.bare[begin:end]):
        return [(route.end(), expression_end(source, route.end(), end))]
    return returned(source, begin, end) or [
        (m.end(), expression_end(source, m.end(), end))
        for m in re.compile(r"\breturn\b").finditer(source.bare, begin, end)
    ]


def _yes_or_no(repo: Repo, path: str, place: Span, first: int, asked: int, depth: int = 0) -> bool:
    """Can this expression only be true, false or nothing?"""
    source = parse(repo.files[path])
    start, end = trimmed(source, *place)
    bare = source.bare[start:end]
    if depth > MAX_DEPTH:
        return False
    if bare.startswith("await "):
        start, end = trimmed(source, start + 6, end)
        bare = source.bare[start:end]
    if not bare or _LITERAL.fullmatch(bare) or bare.startswith("!"):
        return True

    def each(spans: list[Span]) -> bool:
        return all(_yes_or_no(repo, path, span, first, asked, depth + 1) for span in spans)

    if bare.startswith("{"):  # { isAdmin: me.role === "admin" }
        parts = [trimmed(source, *p) for p in split_on(source, start + 1, end - 1, ",")]
        values = []
        for a, b in parts:
            key = re.match(r"[\"']?\w+[\"']?\s*:\s*", source.bare[a:b])
            if "..." in source.bare[a:b]:
                return False
            values.append((a + key.end() if key else a, b))
        return source.pairs.get(start) == end - 1 and each([v for v in values if v[0] < v[1]])
    for operator in ("||", "??"):
        if len(parts := split_on(source, start, end, operator)) > 1:
            return each(parts)
    if len(parts := split_on(source, start, end, "&&")) > 1:
        return each(parts[-1:])
    if any(len(split_on(source, start, end, sign)) == 2 for sign in ("===", "!==", "==", "!=")):
        return "?" not in re.sub(r"\?\.", "", bare)
    if re.fullmatch(r"[A-Za-z_$][\w$]*", bare):
        value = re.compile(rf"\bconst\s+{re.escape(bare)}\s*=\s*").search(source.bare, first, start)
        return bool(value) and each([(value.end(), expression_end(source, value.end(), start))])
    called = re.match(r"([\w$]+)\(", bare)
    if not called or source.pairs.get(start + called.end() - 1) != end - 1:
        return False
    if called[1] == "Boolean":
        return True
    helper = find_declaration(repo, path, called[1])
    return bool(helper) and only_says_yes_or_no(
        repo, helper[0], helper[1].start, helper[1].end, asked + 1
    )
