"""Who gets past the checks in a piece of JavaScript?

The rules of `scan` ask "is there a check for an admin?" and stay quiet when in doubt. `doors` tells
the owner who can open something, so in doubt it must say less, not more. That is why it reads the
conditions here once more, and more strictly:

    if (!user) return ...            whoever comes past this line has an account
    if (!user && !token) return ...  ...or a token: the weaker one of the two counts
    if (a !== b || !user) return ... both had to be false, so the stronger one counts
    if (user) redirect("/home")      proves nothing about the people who come past it

`prove(expression, True)` answers: what do we know about the visitor if this expression is true?
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from enum import IntEnum
from itertools import islice
from typing import TYPE_CHECKING

from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import bound_names, parse
from breaksec.checks.auth._t01_middleware import matcher_covers
from breaksec.doors._js_code import Span, around, expression_end, parts
from breaksec.doors._js_words import (
    ADDRESS,
    ASSIGNED,
    CALL,
    CLAIMED,
    COOKIE,
    EMPTY,
    ENV,
    ENV_KIND,
    ERRORS,
    EVERYONES_ROLE,
    FILLED_IN,
    FOR_EVERYONE,
    FROM_CALLER,
    ID,
    IS_ROLE_NAME,
    IS_SPECIAL,
    LITERAL,
    LOGIN_WORD,
    LOOKS_UP,
    MAX_DEPTH,
    MAX_LOOKS,
    MAX_NESTED,
    METHOD_IS,
    NAME,
    NOT_WHO,
    OPERATOR,
    OWN_ID,
    OWNER_GUARD,
    PATHNAME,
    PEOPLE,
    ROLE,
    ROLE_FILTER,
    ROLE_GUARD,
    SIGNED,
    SQL,
    VERIFIES,
    WRAPPED,
)

if TYPE_CHECKING:
    from breaksec.doors._js_guards import Guards


class Pass(IntEnum):
    """What the visitors who come past a check have in common."""

    ANYONE = 0
    MAYBE = 1  # it depends on something that BREAK can't tell, such as the address
    WEAK = 2  # they have a cookie or header, but nobody looks whether it is real
    ACCOUNT = 3
    UNKNOWN = 4  # somebody gets a "forbidden", but BREAK can't tell who
    OWNER = 5  # it is their own order, note...
    CERTAIN = 6  # they have a role, or know a secret of the server
    NOBODY = 7  # nobody can come past this line


def weakest(levels: list[Pass]) -> Pass:
    """One of these is true, but which one? With `path === ... && !user`, that can be nothing."""
    low = min(levels)
    if low is Pass.MAYBE and max(levels) >= Pass.WEAK:
        return Pass.WEAK
    return low


class Values:
    """The names in one function, and what they stand for."""

    def __init__(self, guards: Guards, path: str, start: int, end: int, given: frozenset) -> None:
        self.guards, self.path, self.start, self.end = guards, path, start, end
        self.source = parse(guards.repo.files[path])
        self.given = given  # parameters that hold the visitor
        self.values: dict[str, tuple[int, str]] = {}  # name -> (its value, all names on the left)
        for match in islice(ASSIGNED.finditer(self.source.code, start, end), MAX_LOOKS):
            for name in bound_names(match[1] or match[2]):
                known = self.values.get(name)  # let user = null; user = await getUser()
                if not known or EMPTY.match(self.source.code, known[0]):
                    self.values[name] = match.end(), match[1] or match[2]
        self._known: dict[tuple, Pass] = {}
        self._calls: list[tuple[str, int, int]] | None = None
        self._nested = 0

    def text(self, span: Span) -> str:
        return self.source.code[slice(*span)]

    # --- What an expression proves ---

    def prove(self, start: int, end: int, want: bool, url: str | None, depth: int) -> Pass:
        source = self.source
        while start < end and source.bare[start].isspace():
            start += 1
        while end > start and source.bare[end - 1].isspace():
            end -= 1
        key = start, end, want, url
        if start >= end or depth > MAX_DEPTH * 2:
            return Pass.ANYONE
        if key not in self._known:
            self._known[key] = Pass.ANYONE
            self._nested += 1
            if self._nested < MAX_NESTED:
                self._known[key] = self._prove(start, end, want, url, depth)
            self._nested -= 1
        return self._known[key]

    def _prove(self, start: int, end: int, want: bool, url: str | None, depth: int) -> Pass:
        bare = self.source.bare
        if bare[start] == "(" and self.source.pairs.get(start) == end - 1:
            return self.prove(start + 1, end - 1, want, url, depth)
        chosen = parts(self.source, start, end, " ? ")
        if len(chosen) == 2:  # a ? b : null
            both = parts(self.source, *chosen[1], " : ")
            if len(both) == 2 and EMPTY.fullmatch(self.text(both[1]).strip()) and want:
                return self.prove(*chosen[0], True, url, depth)
            return Pass.ANYONE
        for operator, all_needed in (("||", not want), ("&&", want), ("??", not want)):
            found = parts(self.source, start, end, operator)
            if len(found) > 1:
                levels = [self.prove(*part, want, url, depth) for part in found]
                return max(levels) if all_needed else weakest(levels)
        if bare[start] == "!" and bare[start + 1] != "=":
            return self.prove(start + 1, end, not want, url, depth)
        for word in ("await ", "Boolean(", "void "):
            if bare.startswith(word, start):
                inside = start + len(word)
                closes = word[-1] == "(" and self.source.pairs.get(inside - 1) == end - 1
                return self.prove(inside, end - 1 if closes else end, want, url, depth)
        return self._term(start, end, want, url, depth)

    def _term(self, start: int, end: int, want: bool, url: str | None, depth: int) -> Pass:
        text = self.text((start, end))
        if EMPTY.fullmatch(text):  # `user.isAdmin ?? false`: false is never true
            return Pass.NOBODY if want else Pass.ANYONE
        if METHOD_IS.search(text) and re.search(r"OPTIONS|HEAD", text):
            return Pass.NOBODY if want else Pass.ANYONE  # not a real visit
        if self._is_about_address(start, end):
            says = None if url is None else self._address(start, end, url)
            if says is None:  # without an address to compare, it says nothing
                return Pass.ANYONE if url is None else Pass.MAYBE
            return Pass.ANYONE if says is want else Pass.NOBODY
        operator = self._operator(start, end)
        if operator:
            left, right = (start, operator[0]), (operator[1], end)
            sign = self.text(operator).strip()
            if sign[0] not in "=!":
                if re.search(r"\.length\s*$|\w\s*$", self.text(left)) and sign == ">":
                    if EMPTY.fullmatch(self.text(right).strip()):
                        return self.prove(*left, want, url, depth)
                return Pass.ANYONE
            return self._compared(left, right, (sign[0] == "=") == want, url, depth)
        return self._truthy(start, end, want, url, depth)

    def _operator(self, start: int, end: int) -> Span | None:
        at = start
        pattern = re.compile(rf"[(\[{{]|{OPERATOR.pattern}")
        while match := pattern.search(self.source.bare, at, end):
            if match[0] not in "([{":
                return match.span() if match[0] != "=>" else None
            at = max(self.source.pairs.get(match.start(), at) + 1, match.end())
        return None

    def _is_about_address(self, start: int, end: int) -> bool:
        return bool(
            PATHNAME.search(self.source.bare, start, end)
            or "createRouteMatcher" in self._list_of(self.text((start, end)))
        )

    def _list_of(self, text: str) -> str:
        """The code of PUBLIC_ROUTES in `PUBLIC_ROUTES.includes(pathname)`, or of isPublic(req)."""
        name = re.match(r"\s*([\w$]+)\s*(?:\.\s*(?:some|includes|find)\s*)?\(", text)
        return self._constant(name[1]) if name else ""

    def _address(self, start: int, end: int, url: str) -> bool | None:
        """Is this condition on the address true for this door? None if BREAK can't tell."""
        text = self.text((start, end))
        texts = self._list_of(text)
        matcher = "createRouteMatcher" in texts
        words = r"(?:startsWith|endsWith|includes)\(\s*(\w+)\s*\)|===?\s*(\w+)"
        for first, second in re.findall(words, text):
            texts += self._constant(first or second)
        addresses = ADDRESS.findall(text) + ADDRESS.findall(texts)
        if not addresses or ".test(" in text or ".match(" in text:
            return None
        urls = {url, re.sub(r"^/\[[^/]*\]", "", url) or "/"}  # [locale]/admin is /en/admin
        if matcher:
            covers = [matcher_covers(a, u) for a in addresses for u in urls]
        elif "startsWith" in text:
            covers = [u.startswith(a) for a in addresses for u in urls]
        elif "endsWith" in text:
            covers = [u.endswith(a) for a in addresses for u in urls]
        elif re.search(r"(?:pathname|url|path)\.includes\(", text):
            covers = [a in u for a in addresses for u in urls]
        else:
            covers = [a.rstrip("/") == u.rstrip("/") for a in addresses for u in urls]
        if True not in covers and None in covers:
            return None
        return (True in covers) != ("!=" in text)

    def _constant(self, name: str) -> str:
        """The code of a list or text, declared here or in an imported file."""
        if name in self.values:
            at = self.values[name][0]
            return self.source.code[at : expression_end(self.source, at, self.end)]
        for file, start, end in self.guards.declared(self.path, name):
            code = parse(self.guards.repo.files[file]).code[start : min(end, start + 5000)]
            if "createRouteMatcher" in code or re.search(r"[\[=]\s*[\"'`\[]", code):
                return code
        return ""

    def _compared(self, left: Span, right: Span, equal: bool, url: str | None, depth: int) -> Pass:
        a, b = self.text(left).strip(), self.text(right).strip()
        if EMPTY.fullmatch(a):
            left, right, a, b = right, left, b, a
        if a.startswith("typeof "):  # typeof user === "object", typeof user !== "undefined"
            exists = equal != ("undefined" in b)
            return self.prove(left[0] + 7, left[1], exists, url, depth)
        if EMPTY.fullmatch(b):
            return self.prove(*left, not equal, url, depth)
        if b == "true":
            level = self.prove(*left, equal, url, depth)
            word = re.search(r"\.(\w+)$", a)  # req.user.ranger !== true
            if equal and level is Pass.ACCOUNT and word and not FOR_EVERYONE.search(word[1]):
                return Pass.WEAK if self._claimed(left) else Pass.CERTAIN
            return level
        both = f"{a} {b}"
        if ENV_KIND.search(both):
            return Pass.MAYBE
        if not equal:
            return Pass.ANYONE
        if LITERAL.fullmatch(a):
            left, right, a, b = right, left, b, a
        if "authenticated" in b and "unauth" not in b:
            return Pass.ACCOUNT
        knows = [self.who(*left, depth), self.who(*right, depth)]
        claimed = any(self._claimed(span) for span in (left, right))
        sources = [self._origin(a), self._origin(b)]
        if any(map(ENV.search, sources)):  # compared with a secret that only the server knows
            other = sources[0] if ENV.search(sources[1]) else sources[1]
            from_caller = claimed or FROM_CALLER.search(other)
            return Pass.CERTAIN if from_caller or max(knows) >= Pass.ACCOUNT else Pass.ANYONE
        level = max(knows)
        if ROLE.search(a) or ROLE.search(b) or IS_ROLE_NAME.fullmatch(a):
            if claimed:  # a role that somebody picks in a form says nothing about them
                return (
                    Pass.WEAK
                    if level >= Pass.WEAK or COOKIE.search(" ".join(sources))
                    else Pass.ANYONE
                )
            if EVERYONES_ROLE.fullmatch(b):
                return max(level, Pass.WEAK)
            return Pass.CERTAIN if level >= Pass.ACCOUNT or self._from_database(a) else Pass.UNKNOWN
        if level < Pass.WEAK:
            return Pass.ANYONE
        if claimed:
            return Pass.WEAK
        if LITERAL.fullmatch(b):  # user.kind === "ranger", user.email === "me@x.com"
            last = re.split(r"\W+", a.rstrip("!)?"))[-1]
            special = re.search(r"(?i)kind|type|group|position|rank|email|(?:^|\W)id$", last)
            is_answer = FOR_EVERYONE.search(b.strip("\"'`"))  # result.kind !== "ok"
            if (
                level >= Pass.ACCOUNT
                and special
                and not is_answer
                and not EVERYONES_ROLE.fullmatch(b)
            ):
                return Pass.CERTAIN
            return min(level, Pass.ACCOUNT)
        me = a if knows[0] >= knows[1] else b
        if level >= Pass.ACCOUNT and (ID.search(a) or ID.search(b) or me.isidentifier()):
            return Pass.OWNER
        return min(level, Pass.ACCOUNT)

    def _origin(self, text: str) -> str:
        """The text itself, or the value of the variable it names."""
        name = text.strip("!?() ")
        if re.fullmatch(r"\w+", name):
            if name in self.values:
                at = self.values[name][0]
                return self.source.code[at : expression_end(self.source, at, self.end)][:300]
            places = self.guards.declared(self.path, name)[:1]
            for file, start, end in places:
                return parse(self.guards.repo.files[file]).code[start : min(end, start + 300)]
        return text

    def _claimed(self, span: Span) -> bool:
        """Does it come from something that visitors can change themselves?"""
        text = self.text(span)
        root = re.match(r"\W*(\w+)", text)
        origin = self._origin(root[1]) if root else ""
        given = (
            r"\W*(?:await\s+)?(?:req|request|c\.req)\.(?:body|query|data|headers?|params|json)\b"
        )
        return any(CLAIMED.search(t) or re.match(given, t) for t in (text, origin))

    def _from_database(self, text: str) -> bool:
        root = re.match(r"\W*(\w+)", text)
        return bool(root and root[1] in self.values and SQL.search(self._origin(root[1])))

    def _truthy(self, start: int, end: int, want: bool, url: str | None, depth: int) -> Pass:
        """A term without a comparison: `user`, `me.isVet`, `isAdmin(user)`, `list.includes(x)`."""
        text, bare = self.text((start, end)), self.source.bare
        listed = re.search(
            r"\.(?:includes|has|some|indexOf)\s?\($", bare[start:end].partition("(")[0] + "("
        )
        opener = bare.find("(", start, end)
        if (
            listed or re.match(r"[^()]{0,200}\.(?:includes|has|some)\(", bare[start:end])
        ) and opener > 0:
            return self._listed(start, opener, end, want, depth)
        name = CALL.match(bare, start, end)
        if name and name[1]:
            return self._called(name[1], start, end, want, url, depth)
        root = re.match(r"([A-Za-z_$][\w$]*)([\w$.?!\[\]\"']*)", text)
        if not root:
            is_visitor = text[:1] in "{[" and self._mentions(start, end, depth)
            return Pass.ACCOUNT if want and is_visitor else Pass.ANYONE
        rest = root[2].replace("?", "").replace("!", "").replace("[0]", "")
        if root[1] in self.values and rest in ("", ".length", ".data", ".rows"):
            at, names = self.values[root[1]]
            stop = expression_end(self.source, at, self.end)
            if (
                want
                and ROLE_FILTER.search(self.source.code, at, stop)
                and self._mentions(at, stop, depth)
            ):
                return Pass.CERTAIN  # the row that says that this visitor is an admin
        if not rest and root[1] in self.values:
            if names.startswith("{") and names.strip("{} ") != "":
                return self._field(at, stop, root[1], names, want, url, depth + 1)
            return self.prove(at, stop, want, url, depth + 1)
        if not want:
            return Pass.ACCOUNT if re.search(r"(?i)anonymous$|guest$", rest) else (
                self._property(start, end, root[1], rest, want, depth))  # fmt: skip
        level = max(
            self.who(start, end, depth), self._property(start, end, root[1], rest, want, depth)
        )
        if level >= Pass.ACCOUNT:
            special = IS_SPECIAL.search(rest) or ROLE.search(rest)
            special = special or re.search(
                r"\.(?:admin|staff|keeper|editor|moderator|operator)$", rest
            )
            if special and not FOR_EVERYONE.search(rest) and not self._claimed((start, end)):
                return Pass.CERTAIN
        return level

    def _field(
        self, at: int, stop: int, name: str, names: str, want: bool, url: str | None, depth: int
    ) -> Pass:
        """const { user, error } = await requireUser(): what does `user` or `error` prove?"""
        original = re.search(rf"(\w+)\s?:\s?(?:\{{[^{{}}]*)?\b{re.escape(name)}\b", names)
        field = original[1] if original else name
        call = CALL.match(self.source.bare, self._after_await(at), stop)
        if call and call[1] and self.guards.declared(self.path, call[1]):
            found = [
                self.guards.proves(*place, want, field, depth)
                for place in self.guards.declared(self.path, call[1])
            ]
            if found and max(found) > Pass.ANYONE:
                return max(found)
        if ERRORS.match(field):
            return self.who(at, stop, depth) if not want else Pass.ANYONE
        if not want:
            return Pass.ANYONE
        level = self.who(at, stop, depth)
        if level >= Pass.ACCOUNT and ROLE.search(f".{field}"):
            return Pass.CERTAIN
        return level

    def _after_await(self, at: int) -> int:
        return re.compile(r"[\s(]*(?:await\s+)?\(?(?:await\s+)?").match(self.source.bare, at).end()

    def _property(self, start: int, end: int, root: str, rest: str, want: bool, depth: int) -> Pass:
        """`result.ok` and `result.error`, where result = await checkAdmin()"""
        if not rest or root not in self.values:
            return Pass.ANYONE
        field, at = rest.strip(".").partition(".")[0], self.values[root][0]
        call = CALL.match(self.source.bare, self._after_await(at), self.end)
        if not call or not call[1]:
            return Pass.ANYONE
        places = self.guards.declared(self.path, call[1])
        found = [self.guards.proves(*place, want, field, depth + 1) for place in places]
        return max(found, default=Pass.ANYONE)

    def _listed(self, start: int, opener: int, end: int, want: bool, depth: int) -> Pass:
        """["admin", "vet"].includes(user.role), ADMINS.includes(user.email), ids.includes(me.id)"""
        if not want:
            return Pass.ANYONE
        inside = opener + 1, self.source.pairs.get(opener, end)
        owner, value = (start, opener), self.text(inside).strip()
        level = max(self.who(*inside, depth), Pass.ANYONE)
        if self._claimed(inside):
            return min(level, Pass.WEAK)
        listed = self.text(owner)
        if ROLE.search(value) or IS_ROLE_NAME.fullmatch(value):
            roles = re.findall(
                r"[\"'`]\w+[\"'`]",
                self._origin(listed.partition(".")[0]) if "[" not in listed else listed,
            )
            if any(map(EVERYONES_ROLE.fullmatch, roles)):
                return max(min(level, Pass.ACCOUNT), Pass.WEAK)
            return (
                Pass.CERTAIN
                if level >= Pass.ACCOUNT or self._from_database(value)
                else Pass.UNKNOWN
            )
        if ROLE.search(listed) and LITERAL.fullmatch(value):  # user.roles.includes("admin")
            of_visitor = self.who(*owner, depth) >= Pass.ACCOUNT
            if self._claimed(owner) or EVERYONES_ROLE.fullmatch(value):
                return Pass.ACCOUNT if of_visitor else Pass.WEAK
            return Pass.CERTAIN if of_visitor else Pass.UNKNOWN
        if level >= Pass.ACCOUNT:
            if re.search(r"(?i)email$", value) and re.search(r"(?i)admin|staff|allow", listed):
                return Pass.CERTAIN
            return Pass.OWNER if ID.search(value) else Pass.ACCOUNT
        return Pass.ANYONE

    def _called(
        self, name: str, start: int, end: int, want: bool, url: str | None, depth: int
    ) -> Pass:
        text = self.text((start, end))
        places = self.guards.declared(self.path, name)
        if places:
            level = Pass.ANYONE
            for place in places:
                given = self.given_to(start, end, place[0], place[1], depth + 1)
                level = max(level, self.guards.proves(*place, want, "", depth + 1, given))
            if level is Pass.CERTAIN and self._claimed((start, end)):
                level = Pass.WEAK
            if level is Pass.ANYONE and want and LOOKS_UP.match(text) and len(places) == 1:
                return self.who(start, end, depth)
            asks = SQL.search(text) and self._asks_database(start, end, depth)
            if level is Pass.ANYONE and want and asks:
                return Pass.ACCOUNT
            if (
                level is Pass.ANYONE
                and want
                and (ROLE_GUARD.search(name) or OWNER_GUARD.match(name))
            ):
                return Pass.UNKNOWN  # canViewAdmin(session) decides in a way that BREAK can't read
            return level
        if SIGNED.search(text):
            around = self.text((self.start, self.end))  # which secret is it compared with?
            ours = "timingSafeEqual" not in text or re.search(r"createHmac|\benv\b|SECRET", around)
            return (Pass.CERTAIN if ours else Pass.WEAK) if want else Pass.ANYONE
        if want and re.search(r"\.equals$", name):  # order.owner.equals(req.user._id)
            opener = self.source.bare.find("(", start, end)
            sides = self.who(start, opener, depth), self.who(opener + 1, end - 1, depth)
            return Pass.OWNER if max(sides) >= Pass.ACCOUNT else Pass.ANYONE
        if not want:
            return Pass.ANYONE
        last = name.rpartition(".")[2]
        if not self._claimed((start, end)):
            if ROLE_GUARD.search(last):
                return Pass.CERTAIN
            if OWNER_GUARD.match(last) and self._mentions(start, end, depth):
                return Pass.OWNER
        return max(self.who(start, end, depth), self.guards.by_name(name, text))

    # --- Is this value the visitor? ---

    def who(self, start: int, end: int, depth: int) -> Pass:
        """ACCOUNT if this value is the signed-in visitor (or something of them), WEAK if it is
        only what a cookie or header says."""
        code, end = self.source.code, min(end, start + 1500)
        if depth > MAX_DEPTH * 2:
            return Pass.ANYONE
        key = start, end, "who", None
        if key in self._known:
            return self._known[key]
        self._known[key] = Pass.ANYONE
        text = code[start:end]
        root = re.match(
            r"[\s(!]*(?:await\s+)?[\s(]*(?:await\s+)?(?:(?:Number|String|parseInt)\()?([A-Za-z_$][\w$]*)",
            text,
        )
        level = Pass.ANYONE
        if CLAIMED.search(text) and not VERIFIES.search(text):
            level = Pass.WEAK
        elif LOOKS_UP.search(text) or VERIFIES.search(text) or self._starts_with_visitor(text):
            level = Pass.ACCOUNT
        elif root and root[1] in self.given:
            level = Pass.ACCOUNT
        elif root and root[1] in self.values:
            at = self.values[root[1]][0]
            level = self.who(at, expression_end(self.source, at, self.end), depth + 1)
        elif root and self._is_given_by_wrapper(root[1], start):
            level = Pass.ACCOUNT
        elif call := CALL.match(self.source.bare, self._after_await(start), end):
            for place in self.guards.declared(self.path, call[1] or ""):
                level = max(
                    level, min(self.guards.proves(*place, True, "", depth + 1), Pass.ACCOUNT)
                )
        if level is Pass.ANYONE and self._asks_database(start, end, depth):
            level = Pass.ACCOUNT
        if level is Pass.ANYONE and COOKIE.search(text) and LOGIN_WORD.search(text):
            level = Pass.WEAK
        self._known[key] = level
        return level

    def _starts_with_visitor(self, text: str) -> bool:
        """`req.user.id`, but not `await getBoats(req.user?.id)`: that can work without a login."""
        found = self.guards.visitor.search(text)
        return bool(found and WRAPPED.fullmatch(text[: found.start()]))

    def _asks_database(self, start: int, end: int, depth: int) -> bool:
        """`await db.sessions.findOne({ token })`: the database says whose token this is."""
        if (
            not SQL.search(self.source.code, start, end)
            and "await" not in self.source.bare[start:end]
        ):
            return False
        for name in islice(NAME.finditer(self.source.bare, start, end), 40):
            if name[0] in self.values and not start <= self.values[name[0]][0] < end:
                at = self.values[name[0]][0]
                text = self.source.code[at : expression_end(self.source, at, self.end)]
                if COOKIE.search(text) and not CLAIMED.search(text):
                    if self._is_login_name(name[0], text):
                        return True
                elif (
                    self.who(at, expression_end(self.source, at, self.end), depth + 1)
                    >= Pass.ACCOUNT
                ):
                    if self._is_own_row(start, end, name.start()):
                        return True
        inside = self.source.code[start:end]
        for found in self.guards.visitor.finditer(inside):
            if self._is_own_row(start, end, start + found.start()):
                return True
        return bool(SQL.search(inside) and COOKIE.search(inside) and not CLAIMED.search(inside)
                    and re.search(r"(?i)session|token|login", inside))  # fmt: skip

    def _is_own_row(self, start: int, end: int, at: int) -> bool:
        """members.findById(user.id) finds the visitor. boats.find({ ownerId: user.id }) doesn't."""
        code = self.source.code
        return bool(OWN_ID.search(code, max(at - 60, start), at) or PEOPLE.search(code, start, end))

    @staticmethod
    def _is_login_name(name: str, text: str) -> bool:
        return bool(LOGIN_WORD.search(name) or LOGIN_WORD.search(text) or name in ("id", "cookie"))

    def _is_given_by_wrapper(self, name: str, at: int) -> bool:
        """withUser(async (req, user) => ...), onCall(async ({ auth, data }) => ...)"""
        if not re.search(
            r"(?i)^(?:auth|session|\w*user(?:id)?|me|member|account|viewer|claims)$", name
        ):
            return False
        for block in around(self.source, at, self.start):
            if block.kind not in ("function", "callback"):
                continue
            head = self.source.bare[max(block.start - 300, self.start) : block.start]
            arrow = re.search(r"\(([^()]*)\)[^()]*$", head)
            if arrow and re.search(rf"\b{re.escape(name)}\b", arrow[1]):
                return True
        return False

    def _mentions(self, start: int, end: int, depth: int = 0) -> bool:
        """Is the visitor somewhere in this code?"""
        return next(self.visitors_in(start, end, depth), None) is not None

    def visitors_in(self, start: int, end: int, depth: int = 0) -> Iterator[Span]:
        """Where the visitor is named: `user.id`, `session.user.email`, `userId`."""
        for match in islice(self.guards.visitor.finditer(self.source.code, start, end), 100):
            yield match.span()
        for match in islice(NAME.finditer(self.source.bare, start, end), MAX_LOOKS):
            if self.is_visitor(match[0], match.start(), depth):
                yield match.span()
        for filled in islice(FILLED_IN.finditer(self.source.code, start, end), 50):
            for match in NAME.finditer(self.source.code, *filled.span(1)):  # `id = ${user.id}`
                if self.is_visitor(match[0], match.start(), depth):
                    yield match.span()

    def is_visitor(self, name: str, at: int, depth: int = 0) -> bool:
        if name in self.given:
            return True
        if name in self.values:
            value = self.values[name][0]
            if value <= at < expression_end(self.source, value, self.end):
                return False
            stop = expression_end(self.source, value, self.end)
            return self.who(value, stop, depth + 1) >= Pass.WEAK or self._derived(
                value, stop, depth
            )
        return self._is_given_by_wrapper(name, at)

    def _derived(self, start: int, end: int, depth: int) -> bool:
        """const me = await db.user.findUnique({ where: { id: session.user.id } })"""
        key = start, end, "derived", None
        if key not in self._known:
            self._known[key] = Pass.ANYONE
            is_made = "(" in self.source.bare[start:end] or self.source.bare[start] == "{"
            if is_made and depth < MAX_DEPTH and self._mentions(start, end, depth + 1):
                self._known[key] = Pass.ACCOUNT
        return self._known[key] is not Pass.ANYONE

    def is_who(self, start: int, end: int, depth: int = 0) -> bool:
        """Is this value the visitor or their id, and not just their name or picture?"""
        code = self.source.code
        return any(
            not NOT_WHO.match(code[b : b + 20]) and not NOT_WHO.search(code[a:b])
            for a, b in self.visitors_in(start, end, depth)
        )

    def given_to(self, at: int, stop: int, file: str, start: int, depth: int = 0) -> frozenset[str]:
        """The parameters of a helper that get the visitor: getOrders(user.id)"""
        source, helper = self.source, parse(self.guards.repo.files[file])
        if source.bare[at] == "<":  # <Orders userId={user.id} />
            tag = source.code[at : at + 500].partition(">")[0]
            props = re.finditer(r"\b(\w{1,60})=(\{)", tag)
            return frozenset(
                m[1]
                for m in props
                if self.is_who(at + m.start(2), source.pairs.get(at + m.start(2), at), depth)
            )
        opener, first = source.bare.find("(", at, stop), helper.bare.find("(", start)
        if opener < 0 or first < 0:
            return frozenset()
        names: set[str] = set()
        for value, parameter in zip(split(source, opener), split(helper, first), strict=False):
            text = helper.code[slice(*parameter)]
            if text.startswith("{") and source.bare[value[0]] == "{":  # f({ id, userId: user.id })
                for a, b in split(source, value[0]):
                    name = re.match(r"\w+", source.code[a:b])
                    if name and self.is_who(a, b, depth):
                        names.add(name[0])
            elif self.is_who(*value, depth):
                inside = text.partition("}")[0]  # { user, id }: Auth
                names.update(
                    re.findall(r"\w+", inside) if text[:1] == "{" else re.findall(r"^\w+", text)
                )
        return frozenset(names)

    def asks_about(self, start: int, end: int) -> bool:
        """canEdit(user, postId): does a check get the visitor together with something else?"""
        for name, a, _ in self.calls():
            if start <= a < end and OWNER_GUARD.match(name.rpartition(".")[2]):
                opener = self.source.bare.find("(", a)
                values = split(self.source, opener)
                known = [self.is_who(*value) for value in values]
                others = [v for v, is_who in zip(values, known, strict=True) if not is_who]
                if any(known) and any(not LITERAL.fullmatch(self.text(v)) for v in others):
                    return True
        return False
