"""Who gets past the checks in a function: its `if`s, the helpers it calls, and its middleware.

`_js_values.py` judges one condition. This file looks at what happens after it, and whether every
visitor comes to that line.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice

from breaksec.checks.auth._routes import definitions
from breaksec.checks.auth._t01_code import INLINE_ACTION, is_code, parse
from breaksec.doors._js_code import Span, around, back, expression_end, parts
from breaksec.doors._js_values import Pass, Values, weakest
from breaksec.doors._js_words import (
    ANSWERS,
    AUTH_PROTECT,
    BAD_INPUT,
    CALL,
    DECORATED,
    EMPTY,
    ERRORS,
    EVERYONES_ROLE,
    FORBIDDEN,
    IF,
    KEEPS_OUT,
    KEYWORD,
    LETS_IN,
    LOGIN_GUARD,
    MAX_DEPTH,
    MAX_LOOKS,
    MAX_STEPS,
    MIDDLEWARE,
    NAME,
    NOT_A_VISITOR,
    ONLY_METHOD,
    PASSWORD,
    PROTECT,
    REFUSED_PAGE,
    REMEMBERED,
    RETURN,
    RETURN_CHOICE,
    ROLE_ARGUMENT,
    ROLE_FILTER,
    ROLE_GUARD,
    SIGNED,
    SQL,
    THROWS,
    UNAUTHORIZED,
    VERIFIES,
    VISITOR,
    WRAPPER,
)
from breaksec.models import Repo


class Guards:
    """Answers questions about the checks in one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self._known: dict[tuple, Pass] = {}
        self._scopes: dict[tuple, Scope] = {}
        self.steps = 0
        self.remembered = self._names_on_request()
        names = "|".join(map(re.escape, sorted(self.remembered))) or r"\b\B"
        self.visitor = re.compile(
            rf"{VISITOR.pattern}|\b(?:req(?:uest)?|res\.locals|ctx|context|c\.var)[?!]?\.(?:{names})\b"
            rf"|\bc(?:tx|ontext)?\.get\(\s?[\"'](?:{names})[\"']"
        )

    def _names_on_request(self) -> set[str]:
        """Apps have their own names for the visitor: req.maker = row, c.set("sleeper", ...)."""
        found: set[str] = set()
        for path, text in self.repo.files.items():
            if not is_code(path) or not re.search(r"(?i)cookie|session|token|jwt", text):
                continue
            for match in islice(REMEMBERED.finditer(text), 50):
                found.add(match[1] or match[2] or match[3])
        return {name for name in found if name not in NOT_A_VISITOR} if len(found) < 200 else set()

    def scope(self, path: str, start: int, end: int, given: frozenset[str] = frozenset()) -> Scope:
        key = path, start, end, given
        if key not in self._scopes:
            self._scopes[key] = Scope(self, path, start, end, given)
        return self._scopes[key]

    def wall(
        self, path: str, start: int, end: int, mode: str = "handler", url: str | None = None,
        depth: int = 0, skip: tuple[Span, ...] = (),
    ) -> Pass:  # fmt: skip
        """What everyone who comes to the end of this code has in common.

        mode "handler": a `return` keeps people out. "guard": the code is middleware, so it has to
        answer. "helper": the code that calls it goes on, unless the helper throws. "answer": the
        same, but that code looks at what the helper returned.
        """
        key = path, start, end, mode, url, skip
        if key not in self._known:
            self._known[key] = Pass.ANYONE  # in case two helpers call each other
            self.steps += 1
            if depth <= MAX_DEPTH and self.steps < MAX_STEPS:
                self._known[key] = self.scope(path, start, end).wall(mode, url, depth, skip)
        return self._known[key]

    def proves(
        self, path: str, start: int, end: int, want: bool, field: str, depth: int,
        given: frozenset[str] = frozenset(),
    ) -> Pass:  # fmt: skip
        """What we know if the answer of this helper (or a field of it) is truthy or falsy."""
        key = path, start, end, want, field, given
        if key not in self._known:
            self._known[key] = Pass.ANYONE
            self.steps += 1
            if depth <= MAX_DEPTH and self.steps < MAX_STEPS:
                scope = self.scope(path, start, end, given)
                self._known[key] = scope.answer(want, field, depth)
        return self._known[key]

    def declared(self, path: str, name: str) -> list[tuple[str, int, int]]:
        """The functions in this repo that a name can mean."""
        found = [(f, p.start, p.end) for f, p in definitions(self.repo, path, name)]
        if found or "." not in name:
            return found
        last = name.rpartition(".")[2]  # fastify.decorate("needMaker", async (req) => ...)
        if not name.startswith(("fastify.", "app.", "server.", "instance.")):
            return []
        pattern = re.compile(DECORATED.format(re.escape(last)))
        for file, text in self.repo.files.items():
            if "decorate(" in text and is_code(file) and last in text:
                source = parse(text)
                if match := pattern.search(source.code):
                    opener = source.bare.find("(", match.start())
                    return [(file, match.end(), source.pairs.get(opener, match.end()))]
        return []

    def by_name(self, name: str, text: str) -> Pass:
        """Judge a guard that we can't read by its name. `text` is the whole call."""
        last = name.rpartition(".")[2]
        if PROTECT.search(name):
            return Pass.CERTAIN if re.search(r"role|permission", text) else Pass.ACCOUNT
        if re.search(r"(?i)limit|logger|cors|pars|error|token(?:izer|s$)", last):
            return Pass.ANYONE
        if ROLE_GUARD.search(last):
            return Pass.CERTAIN
        if LOGIN_GUARD.search(last) or LOGIN_GUARD.search(name):
            return Pass.CERTAIN if re.search(r"(?i)[\"'`]admin", text) else Pass.ACCOUNT
        return Pass.ANYONE


class Scope(Values):
    """One function: what its values stand for, and what the whole of it proves."""

    # --- What a whole function proves ---

    def reached(self, at: int, skip: tuple[Span, ...], url: str | None, depth: int) -> Pass | None:
        """Does this line always run? None: no, or it belongs to another function.

        MAYBE: only sometimes. ANYONE: always.
        """
        if any(start <= at < end for start, end in skip):
            return None
        result = Pass.ANYONE
        for block in around(self.source, at, self.start):
            if block.kind in ("callback", "inner"):
                return None
            if block.kind == "branch":
                result = Pass.MAYBE
            elif block.kind == "if" and not ONLY_METHOD.fullmatch(self.text(block.condition)):
                level = self.prove(*block.condition, True, url, depth)
                refused = self.prove(*block.condition, False, url, depth)
                if level is Pass.NOBODY and url is not None:
                    return None
                if refused is not Pass.NOBODY:
                    result = Pass.MAYBE
        return result

    def inside(self, at: int, depth: int = 0) -> Pass:
        """What the `if (isAdmin) {` around this line proves."""
        blocks = around(self.source, at, self.start)
        found = [self.prove(*b.condition, True, None, depth) for b in blocks if b.kind == "if"]
        return max(found, default=Pass.ANYONE)

    def _ifs(self) -> Iterator[tuple[Span, Span, int]]:
        """(the condition, what happens if it is true, where the `if` is)"""
        source = self.source
        for match in islice(IF.finditer(source.bare, self.start, self.end), MAX_LOOKS):
            closer = source.pairs.get(match.end())
            if closer is None:
                continue
            body = closer + 1
            while source.bare[body : body + 1].isspace():
                body += 1
            if source.bare[body : body + 1] == "{":
                stop = source.pairs.get(body, body)
            else:
                stop = expression_end(source, body, self.end)
            yield (match.end() + 1, closer), (body, stop), match.start()

    def calls(self) -> list[tuple[str, int, int]]:
        """(name, start, end) of every call in this code."""
        if self._calls is None:
            self._calls = []
            for match in islice(CALL.finditer(self.source.bare, self.start, self.end), MAX_LOOKS):
                name = match[1] or match[2]
                if name and not KEYWORD.search(name):
                    end = self.source.pairs.get(match.end(), match.end()) + 1
                    self._calls.append((name, match.start(), end))
            for match in islice(AUTH_PROTECT.finditer(self.source.bare, self.start, self.end), 20):
                end = self.source.pairs.get(match.end(), match.end()) + 1
                self._calls.append(("auth.protect", match.start(), end))
        return self._calls

    def wall(self, mode: str, url: str | None, depth: int, skip: tuple[Span, ...]) -> Pass:
        source = self.source
        if not skip:  # a server action inside a page is a door of its own
            actions = INLINE_ACTION.finditer(source.code, self.start + 1, self.end)
            skip = tuple((m.start(), source.pairs.get(m.start(2), m.end())) for m in actions)
        level, exits = Pass.ANYONE, []
        in_conditions: list[Span] = []
        for condition, body, at in self._ifs():
            in_conditions.append(condition)
            after = self._own_text(body)
            sees = self.reached(at, skip, url, depth)
            if sees is None:
                continue
            if self._goes_on(body, mode):  # if (isPublic) return next()
                found = self.prove(*condition, True, url, depth)
                if found is not Pass.NOBODY and level < Pass.NOBODY:
                    exits.append(max(found, level))
                continue
            found = self._refusal(condition, after, body, mode, url, depth)
            if sees is Pass.MAYBE:
                found = min(found, Pass.WEAK)
            level = max(level, found)
        for match in RETURN_CHOICE.finditer(source.code, self.start, self.end):
            level = max(level, self._choice(match, mode, url, depth, skip))
        for name, start, end in self.calls():
            if any(a <= start < b for a, b in in_conditions):
                continue
            found = self._stops(name, start, end, mode, url, depth)
            if found > level:
                sees = self.reached(start, skip, url, depth)
                if sees is Pass.MAYBE:  # if (path !== "/") await requireUser()
                    is_guard = self.guards.by_name(name, "") is not Pass.ANYONE
                    found = Pass.WEAK if is_guard else Pass.ANYONE
                level = max(level, found if sees is not None else Pass.ANYONE)
        for used in MIDDLEWARE.finditer(source.bare, self.start, self.end):  # TanStack Start
            for name in NAME.finditer(used[1]):
                level = max(level, self._named_guard(name[0], used[0], url, depth))
        if mode in ("handler", "helper") and self._ends_with_refusal():
            ways = [
                condition
                for condition, body, at in self._ifs()
                if self._lets_in(condition, body, mode, url, depth)
                and self.reached(at, skip, url, depth) is Pass.ANYONE
            ]
            if ways:
                found = [self.prove(*condition, True, url, depth) for condition in ways]
                return max(level, min(min(found), Pass.CERTAIN))
        if exits:
            tail = [m for m in LETS_IN.finditer(source.bare, self.start, self.end)
                    if not any(b.kind == "if" for b in around(source, m.start(), self.start))
                    and not self._has_if_before(m.start())]  # fmt: skip
            sure = exits + ([level] if tail or mode != "guard" else [])
            low = weakest(sure)
            # Some get in without the later check, and BREAK can't tell who.
            level = Pass.WEAK if low < Pass.WEAK <= level and Pass.MAYBE in exits else low
        return level if level not in (Pass.MAYBE, Pass.NOBODY) else Pass.ANYONE

    def _lets_in(self, condition: Span, body: Span, mode: str, url: str | None, depth: int) -> bool:
        """if (user) { return page } - before an end that refuses everybody else"""
        text = self._own_text(body)
        says_no = UNAUTHORIZED.search(text) or FORBIDDEN.search(text)
        refuses = self._refusal(condition, text, body, mode, url, depth) is not Pass.ANYONE
        return bool(re.search(r"\breturn\b", text)) and not says_no and not refuses

    def _goes_on(self, body: Span, mode: str) -> bool:
        """Does `if (...) { body }` let people in, before the checks that follow?

        Middleware does that with next(), or with a `return` without an answer. A helper such as
        getUser() does it with any `return`: only what it throws stops the code that called it.
        """
        if mode in ("handler", "answer"):
            return False
        text = self._own_text(body)
        if mode == "helper":
            return bool(re.search(r"\breturn\b", text)) and not THROWS.search(text)
        silent = re.search(r"\breturn(?:\s+(?:null|undefined))?\s*(?:[;}]|\n|$)", text)
        return bool(LETS_IN.search(text) or (silent and not ANSWERS.search(text)))

    def _own_text(self, body: Span) -> str:
        """The code in these braces, without what stands in an `if` of its own."""
        body = body[0], min(body[1], body[0] + 3000)
        text, bare = self.source.code[slice(*body)], self.source.bare
        for match in islice(IF.finditer(bare, *body), 50):
            opener = self.source.pairs.get(match.end(), match.end()) + 1
            while bare[opener : opener + 1].isspace():
                opener += 1
            end = self.source.pairs.get(opener, 0) or expression_end(self.source, opener, body[1])
            a, b = match.start() - body[0], min(end, body[1]) - body[0]
            text = text[:a] + " " * (b - a) + text[b:]
        return text

    def _ends_with_refusal(self) -> bool:
        """if (user) { return ... } throw new Error("Unauthorized")"""
        bare = self.source.bare
        end = back(bare, self.end)
        while (
            bare[end - 1 : end] in ("}", ";", ")")
            and self.source.pairs.get(end - 1, -1) <= self.start + 400
        ):
            if bare[end - 1] == ")" and self.source.pairs.get(end - 1, self.start) > self.start:
                break
            end = back(bare, end - 1)
        first = max(bare.rfind(c, self.start, end) for c in ";{}") + 1
        last = self.source.code[first:end].strip()
        says_no = FORBIDDEN.search(last) or UNAUTHORIZED.search(last)
        to_login = re.match(r"(?:return\s+)?redirect\([^)]*(?i:log-?in|sign-?in|auth)", last)
        stops = re.match(r"throw\b|(?:return\s+)?(?:notFound|forbidden|unauthorized)\(", last)
        return bool(stops or to_login or (last.startswith("return") and says_no))

    def _has_if_before(self, at: int) -> bool:
        """if (x) return next(): the `if` has no braces."""
        before = back(self.source.bare, at)
        if self.source.bare[before - 6 : before] == "return":
            before = back(self.source.bare, before - 6)
        opener = self.source.pairs.get(before - 1) if self.source.bare[before - 1] == ")" else None
        return opener is not None and bool(
            re.search(r"\bif\s?$", self.source.bare[max(opener - 5, 0) : opener])
        )

    def _refusal(
        self, condition: Span, after: str, body: Span, mode: str, url: str | None, depth: int
    ) -> Pass:
        """What is known about people who come past `if (condition) { after }`."""
        pattern = KEEPS_OUT[mode]
        if not pattern.search(after):
            return Pass.ANYONE
        firm = THROWS.search(after) or FORBIDDEN.search(after) or UNAUTHORIZED.search(after)
        if not firm and (SQL.search(after) or "await" in after):
            return Pass.ANYONE  # if (!isAdmin) return ownOrders(): another way, not a refusal
        level = self.prove(*condition, False, url, depth)
        if level is Pass.NOBODY:
            return Pass.ANYONE  # everybody is sent on, such as from / to /home
        if BAD_INPUT.search(after) and level < Pass.ACCOUNT:
            return Pass.ANYONE
        names = re.findall(r"(?<![\w.])[a-z]\w*", self.text(condition))[:5]
        about = self.text(condition) + " ".join(self._origin(n) for n in names if n in self.values)
        if level < Pass.ACCOUNT and not PASSWORD.search(about):
            if FORBIDDEN.search(after):
                return Pass.UNKNOWN
            if UNAUTHORIZED.search(after):
                return Pass.WEAK
        return level

    def refuses(self, body: Span) -> bool:
        text = self._own_text(body)
        return bool(THROWS.search(text) or FORBIDDEN.search(text) or UNAUTHORIZED.search(text)
                    or re.search(r"\b404\b", text))  # fmt: skip

    def _choice(
        self, match: re.Match[str], mode: str, url: str | None, depth: int, skip: tuple[Span, ...]
    ) -> Pass:
        """return isAdmin ? <Panel /> : <Denied />, and req.isAdmin ? next() : res.status(403)"""
        start, end = match.span(1)
        if mode in ("helper", "answer") or self.reached(start, skip, url, depth) is not Pass.ANYONE:
            return Pass.ANYONE
        rest = self.source.code[match.end() : match.end() + 60].lstrip(" (\n")
        if mode == "guard" and not LETS_IN.match(rest):
            return Pass.ANYONE
        other = parts(
            self.source, match.end(), expression_end(self.source, match.end(), self.end), ":"
        )
        no = self.text(other[-1]).strip() if len(other) > 1 else ""
        if REFUSED_PAGE.match(no):
            return self.prove(start, end, True, url, depth)
        return Pass.ANYONE

    def _stops(
        self, name: str, start: int, end: int, mode: str, url: str | None, depth: int
    ) -> Pass:
        """What a call proves, whatever the code does with the answer."""
        source, text = self.source, self.source.code[start:end]
        signed = SIGNED.search(f"{name}(")
        if signed or VERIFIES.search(f"{name}(") or VERIFIES.match(text):
            if "timingSafeEqual" in name or not self._catch_refuses(start, mode):
                return Pass.ANYONE
            return Pass.CERTAIN if signed else Pass.ACCOUNT
        places = self.guards.declared(self.path, name)
        if not places and "." in name:  # authAction.schema(...).action(...)
            root = name.partition(".")[0].strip("?!")
            piece = source.by_name.get(root)
            is_wrapper = WRAPPER.search(root) and self._leads(start)
            if is_wrapper and (piece or root in source.imports):
                places = self.guards.declared(self.path, root)
            if is_wrapper and not places:
                return self.guards.by_name(root, text)
        if not places:
            return self.guards.by_name(name, text) if not self._only_asks(name) else Pass.ANYONE
        whole = self._leads(start) or self._returned(start)
        found = [Pass.ANYONE]
        for file, a, b in places[:3]:
            if file == self.path and a <= self.start < b:
                continue
            if parse(self.guards.repo.files[file]).is_client:
                continue
            found.append(
                self.guards.wall(file, a, b, "handler" if whole else "helper", url, depth + 1)
            )
            if ROLE_ARGUMENT.search(text) and found[-1] is Pass.CERTAIN:
                roles = re.findall(r"[\"'`]\w+[\"'`]", text[:200])
                if roles and all(map(EVERYONES_ROLE.fullmatch, roles)):
                    found[-1] = Pass.ACCOUNT
        return max(found)

    def _leads(self, at: int) -> bool:
        """Is this call around the whole function: export const POST = withUser(async ...)?"""
        head = self.source.bare[self.start : at]
        return "{" not in re.sub(r"\{[^{}]*\}", "", head) and ";" not in head and "=>" not in head

    def _returned(self, at: int) -> bool:
        head = self.source.bare[max(at - 40, self.start) : at]
        return bool(re.search(r"(?:\breturn|=>)\s+(?:await\s+)?$", head))

    @staticmethod
    def _only_asks(name: str) -> bool:
        """`await isAdmin();` asks yes or no and throws the answer away."""
        return bool(re.search(r"(?:^|\.)(?:is|has|can|check|get)[A-Z_]\w*$", name))

    def _catch_refuses(self, at: int, mode: str) -> bool:
        """try { jwt.verify(token) } catch { return res.status(401) }: does it keep people out?"""
        for block in around(self.source, at, self.start):
            before = back(self.source.bare, block.start)
            if self.source.bare[before - 3 : before] != "try":
                continue
            caught = re.compile(r"\s*catch\s*(?:\([^()]*\))?\s*(?=\{)").match(
                self.source.bare, block.end + 1
            )
            if not caught:
                return True
            text = self.source.code[
                caught.end() : self.source.pairs.get(caught.end(), caught.end())
            ]
            pattern = KEEPS_OUT[mode]
            return bool(pattern.search(text))
        return True

    def _named_guard(self, name: str, text: str, url: str | None, depth: int) -> Pass:
        places = self.guards.declared(self.path, name)
        root, _, last = name.partition(".")
        for file, start, end in (
            self.guards.declared(self.path, root) if last and not places else ()
        ):
            code = parse(self.guards.repo.files[file]).code  # auth = { required: jwt({ ... }) }
            if found := re.search(
                rf"\b{re.escape(last)}\s*:\s*(\w+)\(([^()]{{0,500}})", code[start:end]
            ):
                optional = re.search(r"credentialsRequired\s*:\s*false", found[2])
                return Pass.ANYONE if optional else self.guards.by_name(found[1], found[0])
        if not places:
            return self.guards.by_name(name, text)
        return max(self.guards.wall(*place, "guard", url, depth + 1) for place in places[:3])

    def answer(self, want: bool, field: str, depth: int) -> Pass:
        """What do we know if this function returned something truthy (or falsy)?"""
        source = self.source
        level = self.wall("answer", None, depth, ())
        is_error = bool(field and ERRORS.match(field))
        for condition, body, at in self._ifs():
            after = source.code[body[0] : min(body[1], body[0] + 1000)]
            returned = re.search(r"\breturn\b\s*([^;\n]{0,300})", after)
            if not returned or self.reached(at, (), None, depth) is not Pass.ANYONE:
                continue
            value = returned[1].strip()
            says_no = not value or bool(EMPTY.match(value))
            if (field and is_error != want) if field else says_no == want:
                if not field or not re.match(r"(?:true\b|\{\s*ok:\s*true)", value):
                    found = self.prove(*condition, False, None, depth)
                    level = max(level, found if found < Pass.NOBODY else Pass.ANYONE)
        if want:
            level = max(level, self._returns(field, depth))
        return level if level is not Pass.MAYBE else Pass.ANYONE

    def _returns(self, field: str, depth: int) -> Pass:
        """The weakest of the things that this function can say yes with."""
        source, found = self.source, []
        spans = []
        head = re.compile(r"[^;{}]{0,400}?=>\s*(?![\s{])").match(source.bare, self.start, self.end)
        if head and "{" not in re.sub(r"\{[^{}]*\}", "", head[0]):
            spans.append((head.end(), expression_end(source, head.end(), self.end)))
        for match in islice(RETURN.finditer(source.bare, self.start, self.end), 50):
            kinds = [b.kind for b in around(source, match.start(), self.start)]
            if "callback" not in kinds and "inner" not in kinds:
                spans.append((match.end(), expression_end(source, match.end(), self.end)))
        for start, end in spans:
            text = self.text((start, end)).strip(" ()\n")
            if not text or EMPTY.fullmatch(text):
                continue
            if ROLE_FILTER.search(self._with_origin(text)) and self._mentions(start, end, depth):
                found.append(Pass.CERTAIN)
                continue
            level = self.prove(start, end, True, None, depth)
            level = max(level, self.inside(start, depth), self._if_before(start, depth))
            if level < Pass.ACCOUNT:
                level = max(level, min(self.who(start, end, depth), Pass.ACCOUNT))
            if level < Pass.ACCOUNT and self._mentions(start, end, depth) and text[:1] == "{":
                level = Pass.ACCOUNT
            found.append(level)
        return min(found, default=Pass.ANYONE)

    def _with_origin(self, text: str) -> str:
        """`Boolean(data)`, and where `data` comes from."""
        names = re.findall(r"(?<![\w.])[a-z]\w*", text[:200])
        return text + " ".join(self._origin(n) for n in names if n in self.values)

    def _if_before(self, start: int, depth: int) -> Pass:
        """if (user.isAdmin) return true: what does the `if` without braces prove?"""
        at = back(self.source.bare, start)
        at = back(self.source.bare, at - 6) if self.source.bare[at - 6 : at] == "return" else at
        opener = self.source.pairs.get(at - 1) if self.source.bare[at - 1 : at] == ")" else None
        if opener is None or not re.search(
            r"\bif\s?$", self.source.bare[max(opener - 5, 0) : opener]
        ):
            return Pass.ANYONE
        return self.prove(opener + 1, at - 1, True, None, depth)
