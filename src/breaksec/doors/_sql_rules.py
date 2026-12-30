"""Who gets through an SQL condition such as `auth.uid() = user_id or is_admin()`?

The condition is cut at `or` and `and`, and each part gets an Answer. What we don't recognise is
UNSURE, never CERTAIN. A function of the repo, such as is_admin(), is replaced by what it returns.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from breaksec.checks.secrets._sql import Token, Unclosed, statements
from breaksec.doors._answer import Answer

MAX_DEPTH = 12  # brackets and functions inside each other
MAX_WORDS = 5_000  # in one condition, with its functions written out
BUDGET = 3_000_000  # words looked at for one database; both only matter in hostile files
MAX_WAYS = 64

# Words that say who is asking, after _simplify()
UID, ROLE, EMAIL, JWT = "@uid", "@role", "@email", "@jwt"
WHO = {UID, ROLE, EMAIL, JWT, "current_user", "session_user", "current_setting"}
_CALLS = {"uid": UID, "role": ROLE, "email": EMAIL, "jwt": JWT}
_CLAIMS = {"'sub": UID, "'role": ROLE, "'email": EMAIL}

_ROLE_NAME = re.compile(r'"?(?:\w{1,40}_)?roles?|"?(?:is_?)?(?:super_?)?(?:admin|staff|moderator)')
_FLAG = re.compile(r'"?(?:is_?)?(?:super_?)?(?:admin|staff|moderator)')
# Everybody gets such a role when they sign up.
_ORDINARY_ROLES = set(
    "user users member members customer guest authenticated anon public basic free viewer".split()
)
_USER_TABLES = {"users", "user", "profiles", "profile", "accounts", "members", "user_profiles"}
_IDENTIFIER = re.compile(r'~?"?[^\W\d]\w*')
# Words that can stand in a condition without being a column
_KEYWORDS = set(
    "select from where and or not in is null true false any some all exists as array on join inner "
    "left right outer cross limit like ilike between distinct case when then else end union".split()
)
# Functions of Postgres that only work with the values they get
_PLAIN_FUNCTIONS = _KEYWORDS | set(
    "length char_length octet_length lower upper trim btrim now coalesce nullif array_length "
    "cardinality greatest least abs round date date_trunc extract to_char starts_with position "
    "substring left right split_part foldername filename extension jsonb_typeof concat replace "
    "varchar numeric interval timezone regexp_replace values count unnest storage row".split()
)


@dataclass
class Function:
    path: str
    line: int
    parameters: dict[str, list[str]]  # name -> its default value
    count: int  # of parameters; two functions can share a name
    words: list[str]  # what follows the parameters
    body: list[list[str]] = field(default_factory=list)  # its statements
    readable: bool = True


def split(words: list[str], *stops: str) -> list[list[str]]:
    """Cut at these words, except inside brackets."""
    parts: list[list[str]] = [[]]
    depth = 0
    for word in words:
        depth += (word == "(") - (word == ")")
        if depth == 0 and word in stops:
            parts.append([])
        else:
            parts[-1].append(word)
    return parts


def unwrap(words: list[str]) -> list[str]:
    """Take off the brackets around the whole condition."""
    for _ in range(MAX_DEPTH):
        if words[:1] != ["("] or closing(words, 0) != len(words) - 1:
            break
        words = words[1:-1]
    return words


def closing(words: list[str], opening: int) -> int:
    """The position of the bracket that closes this one, or the end."""
    depth = 0
    for i in range(opening, len(words)):
        depth += (words[i] == "(") - (words[i] == ")")
        if depth == 0:
            return i
    return len(words)


def simplify(words: list[str]) -> list[str]:
    """Write `(select auth.uid()::text)` and its other spellings as @uid, and drop types."""
    new: list[str] = []
    i = 0
    while i < len(words):
        name = words[i + 2].strip('"') if i + 2 < len(words) else ""
        if words[i].strip('"') == "auth" and words[i + 1 : i + 2] == ["."] and name in _CALLS:
            new.append(_CALLS[name])
            i += 5 if words[i + 3 : i + 5] == ["(", ")"] else 3
        elif words[i : i + 2] == [":", ":"]:  # a type: ::text, ::public.app_role, ::varchar(9)[]
            i += 5 if words[i + 3 : i + 4] == ["."] else 3
            if words[i : i + 1] == ["("]:
                i = closing(words, i) + 1
            while words[i : i + 2] == ["[", "]"]:
                i += 2
            continue
        elif new[-1:] == [JWT] and words[i : i + 2] == ["-", ">"]:
            key = i + 2 + (words[i + 2 : i + 3] == [">"])
            if words[key : key + 1] and words[key] in _CLAIMS:
                new[-1] = _CLAIMS[words[key]]
                i = key + 1
            else:
                new += words[i:key]
                i = key
            continue
        elif words[i] == ")" and (wrapped := _wrapped(new)):
            new[wrapped[0] :] = [wrapped[1]]
            i += 1
        else:
            new.append(words[i])
            i += 1
    return new


def _wrapped(new: list[str]) -> tuple[int, str] | None:
    """Do the last words read `( select @uid` or `( select @uid as uid`? Or `( @jwt`?"""
    for size, word in ((3, -1), (5, -3), (4, -2), (2, -1)):
        tail = new[-size:]
        if len(tail) == size and tail[0] == "(" and tail[word] in (UID, ROLE, EMAIL, JWT):
            before = new[-size - 1 : -size]
            called = size == 2 and before and _IDENTIFIER.fullmatch(before[0])
            if (size == 2 and not called) or tail[1] == "select":
                return len(new) - size, tail[word]
    return None


# --- What a subquery proves ----------------------------------------------------------

# Each way into `select 1 from members where ...` is a set of these facts.
_IS_ME, _IS_ROW, _HAS_ROLE, _PLAIN_ROLE, _OTHER = "me", "row", "role", "plain role", "other"
Way = frozenset[str]


class Judge:
    """Answers questions about one database."""

    def __init__(
        self,
        functions: dict[str, Function],
        columns: Callable[[str], set[str]],
        role_is_safe: Callable[[str], bool],
        default_roles: set[str],
    ) -> None:
        self.functions = functions
        self.columns = columns
        self.role_is_safe = role_is_safe  # or can people change it in this table themselves?
        self.plain_roles = _ORDINARY_ROLES | default_roles
        self.budget = BUDGET

    def who(self, words: list[str], table: str = "", bucket: str | None = None) -> Answer:
        """Who gets through? `table` is the one that the policy protects."""
        if len(words) <= MAX_WORDS and self.budget > 0:
            words = self._inline(words, 0)
        self.budget -= len(words) + 1
        if len(words) > MAX_WORDS or self.budget < 0:
            return Answer.UNSURE
        return self._judge(simplify(words), table, bucket, 0)

    def _judge(self, words: list[str], table: str, bucket: str | None, depth: int) -> Answer:
        self.budget -= len(words)
        if depth > MAX_DEPTH or self.budget < 0:
            return Answer.UNSURE
        words = unwrap(words)
        if not words:
            return Answer.UNSURE
        if "case" not in words:
            for operator, pick in (("or", max), ("and", min)):
                parts = split(words, operator)
                if len(parts) > 1:
                    return pick(self._judge(part, table, bucket, depth + 1) for part in parts)
        if bucket is not None and "bucket_id" in words and "select" not in words:
            names = {word for word in words if word[0] == "'"}
            changed = {"not", "!", "<", ">", "like"} & set(words)
            if names and ("=" in words or "in" in words) and not changed:
                return Answer.EVERYONE if "'" + bucket in names else Answer.CERTAIN
        if "select" in words:
            return self._subquery(words, table, depth)
        return self._plain(words)

    def _plain(self, words: list[str]) -> Answer:
        """A condition without a query."""
        text = " ".join(words).lower()
        if text in ("false", "null", "1 = 0"):
            return Answer.CERTAIN  # nobody
        if self._calls_unknown(words):
            return Answer.UNSURE
        asks = WHO.intersection(words)
        if not asks:
            return Answer.EVERYONE  # it is only about the row, such as `published = true`
        if "user_metadata" in text or "raw_user_meta_data" in text:
            return Answer.ACCOUNT  # people can change that themselves
        if len(asks) > 1 or asks & {"current_user", "session_user", "current_setting"}:
            return Answer.UNSURE
        who = asks.pop()
        if text in (f"{who} is not null", f"{who} < > 'anon", f"{who} ! = 'anon"):
            return Answer.ACCOUNT
        if text == f"{who} is null":
            return Answer.EVERYONE
        if "'is_anonymous" in words:
            return Answer.ACCOUNT
        # In `jwt -> 'app_metadata' ->> 'role' = 'admin'`, the texts after an arrow are names.
        names = [w for i, w in enumerate(words) if w[0] == "'" and words[i - 1 : i] == [">"]]
        values = [w[1:] for i, w in enumerate(words) if w[0] == "'" and words[i - 1 : i] != [">"]]
        rest = [w for i, w in enumerate(words) if not (w == ">" and words[i - 1] in "->")]
        if {"not", "<", ">", "!", "coalesce", "case", "distinct", "null"} & set(rest):
            different = "< >" in text or "! =" in text
            return Answer.ACCOUNT if different and who == UID and not values else Answer.UNSURE
        equal = "=" in words or "in" in words
        if who == JWT and names and _FLAG.fullmatch(names[-1][1:]) and not values:
            return Answer.UNSURE if "false" in words else Answer.CERTAIN
        if who == ROLE and equal and values:
            if "anon" in values:
                return Answer.EVERYONE
            if "authenticated" in values:
                return Answer.ACCOUNT
            return Answer.CERTAIN if values == ["service_role"] else Answer.UNSURE
        if equal and values:
            if who == JWT:
                if not names or not _ROLE_NAME.fullmatch(names[-1][1:]):
                    return Answer.UNSURE
                return self._role(values)
            return Answer.CERTAIN if not self._columns_in(words) else Answer.UNSURE
        if (equal or "?" in words or "@" in words) and self._columns_in(words) and who != ROLE:
            return Answer.OWN
        return Answer.UNSURE

    def _role(self, values: list[str]) -> Answer:
        ordinary = any(value.lower() in self.plain_roles for value in values)
        return Answer.ACCOUNT if ordinary else Answer.CERTAIN

    @staticmethod
    def _columns_in(words: list[str]) -> list[str]:
        return [
            w
            for i, w in enumerate(words)
            if _IDENTIFIER.fullmatch(w)
            and w not in _KEYWORDS
            and words[i + 1 : i + 2] not in (["("], ["."])
        ]

    def _calls_unknown(self, words: list[str]) -> bool:
        return any(
            after == "(" and _IDENTIFIER.fullmatch(word) and word not in _PLAIN_FUNCTIONS
            for word, after in zip(words, words[1:], strict=False)
        )

    def _subquery(self, words: list[str], table: str, depth: int) -> Answer:
        """`exists (select ...)`, `team_id in (select ...)` or `(select role ...) = 'admin'`."""
        start = words.index("select")
        if words[start - 1 : start] != ["("]:
            return Answer.UNSURE
        end = closing(words, start - 1)
        outside = words[: start - 1] + words[end + 1 :]
        if {"select", "not", "false", "<", ">", "!", "case"} & set(outside):
            return Answer.UNSURE
        if self._calls_unknown(outside):
            return Answer.UNSURE
        columns, *rest = split(words[start + 1 : end], "from")
        if not rest and "exists" not in outside:  # `(select is_admin())`
            words = [*words[: start - 1], "(", *columns, ")", *words[end + 1 :]]
            return self._judge(words, table, None, depth + 1)
        unclear = {"union", "except", "intersect", "with", "left", "right", "full"}
        if len(rest) != 1 or unclear.intersection(rest[0]):
            return Answer.UNSURE
        source, *conditions = split(rest[0], "where", "on", "group", "order", "limit", "having")
        inner = table_name(source)
        joined = [i + 1 for i, word in enumerate(rest[0]) if word == "join"]
        safe = all(map(self.role_is_safe, [inner, *(table_name(rest[0][i:]) for i in joined)]))
        extra: set[str] = set()
        if UID in outside:
            extra.add(_IS_ME)
        elif WHO.intersection(outside):
            return Answer.UNSURE
        elif self._columns_in(outside):
            extra.add(_IS_ROW)
        values = [w[1:] for w in outside if w[0] == "'"]
        if values:
            named = any(_ROLE_NAME.fullmatch(w) for w in self._columns_in(columns))
            extra.add(self._role_fact(values) if named else _OTHER)
        elif "exists" not in outside and not extra:
            conditions.append(columns)  # (select is_admin from profiles where ...)
        ways = {frozenset(extra)}
        for condition in conditions:
            if condition[:1] == ["by"]:  # order by
                continue
            more = self._ways(condition, table, inner, depth + 1)
            ways = {way | other for way in ways for other in more}
            if len(ways) > MAX_WAYS:
                return Answer.UNSURE
        return max(self._score(way, inner, safe) for way in ways)

    def _ways(self, words: list[str], table: str, inner: str, depth: int) -> set[Way]:
        """The ways through a `where`: a set of facts for each."""
        self.budget -= len(words)
        unsure = {frozenset({_OTHER})}
        if depth > MAX_DEPTH or self.budget < 0 or "case" in words:
            return unsure
        words = unwrap(words)
        parts = split(words, "or")
        if len(parts) > 1:
            ways = set().union(*(self._ways(p, table, inner, depth + 1) for p in parts))
            return ways if len(ways) <= MAX_WAYS else unsure
        parts = split(words, "and")
        if len(parts) > 1:
            ways = {frozenset()}
            for part in parts:
                more = self._ways(part, table, inner, depth + 1)
                ways = {way | other for way in ways for other in more}
                if len(ways) > MAX_WAYS:
                    return unsure
            return ways
        return {self._fact(words, table, inner, depth)}

    def _fact(self, words: list[str], table: str, inner: str, depth: int) -> Way:
        if not words or words in (["1"], ["true"], ["1", "=", "1"]):
            return frozenset()
        if "select" in words:
            answer = self._subquery(words, table, depth)
            facts = {Answer.CERTAIN: {_IS_ME, _HAS_ROLE}, Answer.OWN: {_IS_ME, _IS_ROW}}
            return frozenset(facts.get(answer, {_OTHER}))
        if {"not", "<", ">", "!", "null", "false"} & set(words) or self._calls_unknown(words):
            return frozenset({_OTHER})
        values = [w[1:] for w in words if w[0] == "'"]
        columns = self._columns_in(words)
        equal = "=" in words or "in" in words
        if WHO.intersection(words):
            if not equal or not {UID, EMAIL}.intersection(words) or not columns or values:
                return frozenset({_OTHER})
            return frozenset({_IS_ME, _IS_ROW} if self._outer(words, table, inner) else {_IS_ME})
        if self._outer(words, table, inner):
            return frozenset({_IS_ROW})
        if values and equal and any(_ROLE_NAME.fullmatch(w) for w in columns):
            return frozenset({self._role_fact(values)})
        if not values and columns and _FLAG.fullmatch(columns[-1]):
            return frozenset({_HAS_ROLE})  # `is_admin` or `is_admin = true`
        return frozenset({_OTHER})

    def _role_fact(self, values: list[str]) -> str:
        return _HAS_ROLE if self._role(values) is Answer.CERTAIN else _PLAIN_ROLE

    def _outer(self, words: list[str], table: str, inner: str) -> bool:
        """Does this name a column of the row that the policy is about?"""
        if any(word.startswith("~") for word in words):
            return True
        if table and table != inner and table in words[:-1]:
            return words[words.index(table) + 1] == "."
        own = self.columns(table) - self.columns(inner) if table and self.columns(inner) else set()
        bare = {w for i, w in enumerate(words) if words[i - 1 : i] != ["."]}
        return not own.isdisjoint(bare)

    @staticmethod
    def _score(way: Way, inner: str, role_is_safe: bool) -> Answer:
        if _IS_ME not in way:
            return Answer.UNSURE
        if _IS_ROW in way:  # the boss of one team is somebody with an ordinary account
            return Answer.OWN
        if _HAS_ROLE in way:
            return Answer.CERTAIN if role_is_safe else Answer.UNSURE
        if _PLAIN_ROLE in way or (way == {_IS_ME} and inner in _USER_TABLES):
            return Answer.ACCOUNT
        return Answer.UNSURE

    # --- Functions of the repo ---

    def _inline(self, words: list[str], depth: int) -> list[str]:
        """Replace `is_admin()` by what that function returns, in brackets."""
        new: list[str] = []
        i = 0
        while i < len(words):
            function = self.functions.get(words[i].strip('"'))
            called = words[i + 1 : i + 2] == ["("] and words[max(i - 2, 0) : i] != ["auth", "."]
            result = _returned(function) if function and called else []
            if result and depth < 4 and self.budget > 0:
                end = closing(words, i + 1)
                values = dict(function.parameters)
                given = split(words[i + 2 : end], ",") if end > i + 2 else []
                for name, value in zip(values, given, strict=False):
                    values[name] = _as_argument(value)
                size = sum(len(values.get(word, "1")) for word in result)
                self.budget -= size
                if size <= MAX_WORDS:
                    if new[-1:] == ["."]:  # public.is_admin()
                        del new[-2:]
                    filled = [w for word in result for w in values.get(word, [word])]
                    new += ["(", *self._inline(filled, depth + 1), ")"]
                    i = end + 1
                    if len(new) > MAX_WORDS:
                        return new
                    continue
            new.append(words[i])
            i += 1
        return new


def _as_argument(words: list[str]) -> list[str]:
    """Mark a column of the policy's table, as the function can use the same name."""
    if len(words) == 1 and _IDENTIFIER.fullmatch(words[0]) and words[0] not in _KEYWORDS:
        return ["~" + words[0].lstrip("~")]
    if len(words) == 3 and words[1] == "." and words[0].strip('"') != "auth":
        return ["~" + words[2]]
    return words


def _returned(function: Function) -> list[str]:
    """The one expression that this function returns, or [] if it does more than that."""
    body = [s for s in function.body if s[:1] != ["end"]]
    if len(body) != 1 or not function.readable:
        return []
    words = body[0]
    if words[:1] == ["begin"]:
        words = words[1:]
    if words[:1] == ["return"] and words[1:2] != ["query"]:
        return words[1:]
    if words[:1] != ["select"] or "into" in words:
        return []
    return ["(", *words, ")"] if len(split(words, "from")) > 1 else words[1:]


def table_name(source: list[str]) -> str:
    position = 2 if source[1:2] == ["."] else 0
    return source[position].strip('"') if position < len(source) else ""


def read_function(path: str, tokens: list[Token]) -> tuple[str, str, Function] | None:
    """Schema, name and contents of a `create function` statement."""
    words = [token.text for token in tokens]
    if words[0] != "create" or "function" not in words[:4]:
        return None
    at = words.index("function") + 1
    schema = "public"
    if words[at + 1 : at + 2] == ["."]:
        schema, at = words[at].strip('"'), at + 2
    if words[at + 1 : at + 2] != ["("]:
        return None
    end = closing(words, at + 1)
    parameters, count = {}, 0
    for part in split(words[at + 2 : end], ","):
        part = part[1:] if part[:1] in (["in"], ["inout"], ["variadic"]) else part
        if part and part[0] != "out":
            defaults = split(part, "default", "=")[1:]
            parameters[part[0]] = defaults[0] if defaults else [part[0]]
            count += 1
    body = next(
        (
            token
            for before, token in zip(words[end:], tokens[end + 1 :], strict=False)
            if before == "as" and token.text[0] in "$'"
        ),
        None,
    )
    about = [t.text for t in tokens[end + 1 :] if t is not body]
    found = Function(path, tokens[0].line, parameters, count, about)
    if body is None:
        found.readable = False  # the newer form, `begin atomic ... end`
    else:
        text = body.text[1:].replace("''", "'") if body.text[0] == "'" else body.text[1:]
        for statement in statements(text):
            if isinstance(statement, Unclosed):
                found.readable = False
            else:
                found.body.append([token.text for token in statement])
    return schema, words[at].strip('"'), found


def default_roles(all_statements: Iterable[list[Token]]) -> set[str]:
    """The roles that a new user gets: `role text not null default 'reader'`."""
    found = set()
    for tokens in all_statements:
        if tokens[0].text not in ("create", "alter"):
            continue
        column = ""
        for token, after in zip(tokens, tokens[1:], strict=False):
            if token.text in (",", "("):
                column = after.text
            elif token.text == "column":
                column = after.text
            if token.text == "default" and after.text[0] == "'" and _ROLE_NAME.fullmatch(column):
                found.add(after.text[1:].lower())
    return found
