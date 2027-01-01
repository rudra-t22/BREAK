"""What the checks for threats 6 and 7 share: reading database writes, and who can call them.

Both threats are about a write to the database: "this order is paid", "this code is used".
The same write looks different in Supabase, Prisma, Drizzle, Mongoose, Firestore and SQL, so
this file turns all of them into one shape, `Write`. The checks then only ask simple questions
about it. Reading files, functions and imports is borrowed from the checks for threats 1, 2 and 8.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from functools import lru_cache
from itertools import islice
from pathlib import PurePosixPath

from breaksec.app_code import test_files
from breaksec.checks.auth import _firestore
from breaksec.checks.auth._routes import (
    HelperCall,
    Route,
    definitions,
    helper_calls,
    routes_of,
    split,
)
from breaksec.checks.auth._t01_access import Level
from breaksec.checks.auth._t01_code import Piece, Source, find_declaration, is_code, parse
from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES

# Text comes first, so that the "//" in "https://..." is not taken for a comment. An open
# quote or comment runs to the end; nothing is read twice, so a hostile file stays fast.
# A "/*" right after a letter, "\" or "[" is no comment: image/* or .replace(/\/*$/, "").
_TEXT_OR_COMMENT = re.compile(
    r"""(?P<text> "(?:\\.|[^"\\\n])*+"? | '(?:\\.|[^'\\\n])*+'? | `(?:\\.|[^`\\])*+`? )
    | //[^\n]* | (?<![\w\\\[])/\*(?: .*?\*/ | .* )""",
    re.VERBOSE | re.DOTALL,
)
_IMPORT = re.compile(r"""\bfrom\s{0,9}["']([^"'\n]{1,300})["']""")


def without_comments(text: str) -> str:
    """The code with its comments blanked out. All positions stay the same."""
    return _TEXT_OR_COMMENT.sub(lambda m: m[0] if m["text"] else re.sub(r"[^\n]", " ", m[0]), text)


def line_of(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def code_files_by_name(repo: Repo) -> dict[str, list[str]]:
    """The name that an import uses -> the files it could mean: "pay" -> ["lib/pay.ts"]."""
    files: dict[str, list[str]] = {}
    for path in repo.files:
        file = PurePosixPath(path)
        if file.suffix.lower() in CODE_SUFFIXES:
            name = file.parent.name if file.stem == "index" else file.stem
            files.setdefault(name, []).append(path)
    return files


def imported_names(code: str) -> set[str]:
    """The last part of each import: "pay" for `from "@/lib/pay"`."""
    return {PurePosixPath(target).name for target in _IMPORT.findall(code)}


# --- Database writes ---------------------------------------------------------------------

MAX_KEYS = 1_000  # per object: a real row has a few dozen columns
MAX_WRITES = 200  # per file: real files have a handful, a hostile one could have millions

# supabase.from("orders").update(      prisma.order.update(      db.update(orders).set(
_SUPABASE = re.compile(
    r"""\.from\(\s{0,99}["'`](\w{1,80})["'`]\s{0,99},?\s{0,99}\)\s{0,99}
        \.(update|insert|upsert|delete)\(""",
    re.VERBOSE,
)
_PRISMA = re.compile(
    r"""\b(\w{1,60})\s{0,9}\.\s{0,9}(\w{1,60})\s{0,9}\.\s{0,9}
        (update|updateMany|updateManyAndReturn|create|createMany|createManyAndReturn|upsert|delete|deleteMany)\(""",
    re.VERBOSE,
)
_DRIZZLE = re.compile(r"\b(\w{1,60})\s{0,99}\.(update|insert)\(\s{0,99}(\w{1,80})\s{0,99}\)")
_SQL = re.compile(
    r"""["'`]\s{0,99}(?:(update)\s{1,99}(?:public\.)?(\w{1,80})\s{1,99}set\s
        |(insert)\s{1,99}into\s{1,99}(?:public\.)?(\w{1,80}))""",
    re.VERBOSE | re.IGNORECASE,
)
# Mongoose: Order.updateOne({...}, {...}). MongoDB: db.collection("orders").updateOne(...)
_DOCUMENT = re.compile(
    r"""(?<![\w$])(?:([A-Z]\w{0,60})|[\w.]{1,60}(?:\(\))?\.collection\(\s{0,9}["'`](\w{1,80})["'`]\s{0,9}\))
        \s{0,99}\.\s{0,9}(create|insertOne|insertMany|updateOne|updateMany|findByIdAndUpdate
        |findOneAndUpdate|deleteOne|deleteMany|findOneAndDelete|findByIdAndDelete)(\()""",
    re.VERBOSE,
)
_SAVE = re.compile(r"(?<![\w$.])(\w{1,60})\.save(\()")  # order.status = "paid"; order.save()
_MONGO_OPERATOR = re.compile(r"[\"']?\$(\w{1,20})[\"']?\s?:\s?(?=\{)")
_INCREMENT = re.compile(r"(?:\w{1,40}\.){0,3}increment\((.{0,200})\)", re.DOTALL)
# Realtime Database: db.ref("vouchers/x").update({...}), or update(ref(db, "vouchers/x"), {...})
_TREE = (
    r"""ref\((?:\s{0,9}\w{1,40}(?:\(\))?,)?\s{0,9}["'`]/?(\w{1,60})([^"'`\n]{0,200})["'`]\s?\)"""
)
_TREE_SAVED = re.compile(
    rf"\b(?:const|let)\s{{1,9}}(\w{{1,60}})\s?=\s?[\w.()]{{0,60}}?\b{_TREE}\s?[;\n]"
)
_TREE_WRITE = re.compile(
    rf"\b(?:[\w.()]{{1,60}}\.{_TREE}|(\w{{1,60}}))\s{{0,99}}\.\s?(update|set|push|remove)(\()"
    rf"|(?<![\w.$])(update|set|push|remove)(\()\s{{0,99}}(?:{_TREE}|(\w{{1,60}}))(?=\s?[,)])"
)
_RPC = re.compile(r"""\.rpc\(\s{0,99}["'`](\w{1,80})["'`]""")
_CHAINED = re.compile(r"\s{0,99}\.\s{0,99}(\w{1,40})\s{0,9}\(")
_RECEIVER = re.compile(r"[A-Za-z_$][\w$]{0,60}(?:\(\s{0,9}\))?\s{0,99}$")
_FILTERS = {"eq", "neq", "is", "not", "lt", "lte", "gt", "gte", "in", "match", "or", "filter"}
# Objects with a create or update that are not the database.
_NOT_A_DATABASE = re.compile(r"stripe|paypal|paddle|lemon|openai|redis|resend", re.IGNORECASE)


def plain(name: str) -> str:
    """Prisma's couponRedemption, CouponRedemption and SQL's coupon_redemptions are one name."""
    return name.lower().replace("_", "").removesuffix("s")


@dataclass
class Write:
    """One write to the database, whichever library makes it."""

    table: str  # the name in plain(); for an rpc, the function's name
    op: str  # "update", "insert", "upsert", "delete" or "rpc"
    start: int  # where the database call starts
    end: int
    fields: list[tuple[str, str]] = field(default_factory=list)  # (column, value as written)
    condition: str = ""  # the filter: which rows may be changed
    once: bool = False  # fails if the row exists already
    call: _firestore.Call | None = None  # for Firestore


def writes(source: Source, start: int, end: int) -> list[Write]:
    """The database writes between two positions of a file, in order."""
    code, found = source.code, []
    for match in _SUPABASE.finditer(code, start, end):
        receiver = _RECEIVER.search(code, max(start, match.start() - 120), match.start())
        begin = receiver.start() if receiver else match.start()
        write = Write(plain(match[1]), match[2], begin, match.end())
        write.fields = _object_at(source, match.end(), start)
        for name, opening in _chain(source, match.end() - 1):
            if name in _FILTERS:
                write.condition += code[opening + 1 : source.pairs.get(opening, opening)] + " "
            write.end = source.pairs.get(opening, opening)
        found.append(write)
        if len(found) >= MAX_WRITES:
            break
    for match in _PRISMA.finditer(code, start, end):
        if _NOT_A_DATABASE.search(match[1]) or len(found) >= MAX_WRITES:
            continue
        arguments = dict(_object_at(source, match.end(), start))
        deletes = match[3].startswith("delete")
        if not ({"where"} if deletes else {"data", "create", "update"}) & arguments.keys():
            continue  # not Prisma
        op = "delete" if deletes else match[3][:6].replace("create", "insert")
        write = Write(plain(match[2]), op, match.start(), match.end())
        write.end = source.pairs.get(match.end() - 1, match.end())
        brace = code.find("{", match.end() - 1, match.end() + 200)
        for key, at in _keys(source, brace):
            if key in ("data", "create", "update"):
                write.fields += _object_at(source, at, start)
        write.condition = arguments.get("where", "")
        found.append(write)
    for match in _DRIZZLE.finditer(code, start, end):
        write = Write(plain(match[3]), match[2], match.start(), match.end())
        chained = False
        for name, opening in _chain(source, code.find("(", match.start())):
            write.end = source.pairs.get(opening, opening)
            if name in ("set", "values"):
                write.fields = _object_at(source, opening + 1, start)
                chained = True
            elif name in ("where", "onConflictDoNothing", "onConflictDoUpdate"):
                write.condition += name + " " + code[opening + 1 : write.end]
        if chained and len(found) < MAX_WRITES:
            found.append(write)
    for match in _SQL.finditer(code, start, end):
        if len(found) >= MAX_WRITES:
            break
        text = code[match.end() : match.end() + 600].split("`")[0]
        sets, _, condition = re.sub(r"\bWHERE\b", "where", text, flags=re.I).partition("where")
        fields = re.findall(r"(\w{1,60})\s{0,9}=\s{0,9}([^,\n]{1,120})", sets) if match[1] else []
        op = "update" if match[1] else "insert"
        table = plain(match[2] or match[4])
        once = op == "insert" and bool(re.search(r"(?i)\bon\s{1,9}conflict\b", text))
        found.append(Write(table, op, match.start(), match.end(), fields, condition, once))
    for match in _RPC.finditer(code, start, end):
        if len(found) >= MAX_WRITES:
            break
        receiver = _RECEIVER.search(code, max(start, match.start() - 120), match.start())
        begin = receiver.start() if receiver else match.start()
        write = Write(match[1].lower(), "rpc", begin, match.end())
        comma = re.compile(r"\s{0,99},\s{0,99}").match(code, match.end())
        write.fields = _object_at(source, comma.end(), start) if comma else []
        found.append(write)
    found += [*_document_writes(source, start, end), *_saves(source, start, end)]
    found += _tree_writes(source, start, end)
    for call in _firestore.calls(source, start, end):
        if call.command != "select":
            write = Write(plain(call.table), call.command, call.start, call.end, call=call)
            fields = _object_at(source, call.data, start) if call.data else []
            write.fields = [(key, _INCREMENT.sub(r"+ \1", value)) for key, value in fields]
            write.once = call.name == "create"
            found.append(write)
    return sorted(found, key=lambda w: w.start)[:MAX_WRITES]


def _tree_writes(source: Source, start: int, end: int) -> Iterator[Write]:
    """Firebase Realtime Database: one big tree, so a place is a path and not a table."""
    code = source.code
    if "ref(" not in code[start:end]:
        return
    saved = {m[1]: (m[2], m[3]) for m in islice(_TREE_SAVED.finditer(code, start, end), 100)}
    for match in islice(_TREE_WRITE.finditer(code, start, end), MAX_WRITES):
        chained = bool(match[4])
        table, rest, name = match.group(1, 2, 3) if chained else match.group(8, 9, 10)
        table, rest = (table, rest) if table else saved.get(name, ("", ""))
        parts = split(source, match.start(5 if chained else 7))[0 if chained else 1 :]
        if not table:
            continue
        op = match[4 if chained else 6].replace("push", "insert").replace("remove", "delete")
        write = Write(plain(table), op.replace("set", "upsert"), match.start(), match.end())
        if parts:
            write.fields = _object_at(source, parts[0][0], start)
            steps = re.sub(r"\$\{[^{}]{0,200}\}", "*", rest).strip("/").split("/")
            if not write.fields and re.fullmatch(r"\w{1,60}", steps[-1]):  # guests/ann/drinks
                write.fields = [(steps[-1], code[slice(*parts[0])])]
        yield write


def _document_writes(source: Source, start: int, end: int) -> Iterator[Write]:
    for match in islice(_DOCUMENT.finditer(source.code, start, end), MAX_WRITES):
        parts, method = split(source, match.start(4)), match[3]
        if not parts:
            continue
        op = next(op for op in ("update", "delete", "insert", "create") if op in method.lower())
        op = op.replace("create", "insert")
        write = Write(plain(match[1] or match[2]), op, match.start(), match.end())
        write.end = source.pairs.get(match.start(4), match.end())
        if op == "insert":
            write.fields = _object_at(source, parts[0][0], start)
        else:
            write.condition = source.code[slice(*parts[0])][:600]
            if method.startswith("findById"):
                write.condition = "id " + write.condition
        if op == "update" and len(parts) > 1:
            write.fields = _changes(source, parts[1], start)
        yield write


def _changes(source: Source, place: tuple[int, int], scope: int) -> list[tuple[str, str]]:
    """{ status: "paid", $set: {...}, $inc: { uses: 1 } }: an added number is written "+ 1"."""
    fields = [pair for pair in _object_at(source, place[0], scope) if pair[0][:1] != "$"]
    for operator in islice(_MONGO_OPERATOR.finditer(source.code, *place), 10):
        inside = _object_at(source, operator.end(), scope)
        if operator[1] == "inc":  # taking something away is no reward
            inside = [(k, v if v.startswith("-") else f"+ {v}") for k, v in inside]
        fields += inside if operator[1] != "unset" else []
    return fields


def _saves(source: Source, start: int, end: int) -> Iterator[Write]:
    """const order = await Order.findById(id); order.status = "paid"; await order.save()"""
    code = source.code
    for match in islice(_SAVE.finditer(code, start, end), 20):
        first = max(start, match.start() - 5_000)
        made = re.compile(
            rf"\b(?:const|let)\s{{1,9}}{match[1]}\s{{0,9}}=\s{{0,99}}"
            r"(?:await\s{1,9}([A-Z]\w{0,60})\s{0,9}\.\s?find|new\s{1,9}([A-Z]\w{0,60})\()"
        )
        last = next(iter(reversed(list(made.finditer(code, first, match.start())))), None)
        if not last:
            continue
        write = Write(plain(last[1] or last[2]), "update", match.start(), match.end())
        if last[2]:
            write.op, write.fields = "insert", _object_at(source, last.end(), start)
        changed = re.compile(
            rf"(?<![\w$.]){match[1]}\.(\w{{1,60}})\s?(?:(\+)?=(?![=>])|(\+)\+|\.push\()([^;\n]{{0,200}})"
        )
        for change in islice(changed.finditer(code, last.end(), match.start()), 50):
            value = ("+ " if change[2] or change[3] else "") + change[4].strip()
            write.fields.append((change[1], value))
        yield write


def _chain(source: Source, opening: int) -> Iterator[tuple[str, int]]:
    """The calls chained after the call whose "(" is at `opening`: (name, its "(")."""
    for _ in range(30):
        closing = source.pairs.get(opening)
        call = _CHAINED.match(source.bare, closing + 1) if closing else None
        if not call:
            return
        opening = call.end() - 1
        yield call[1], opening


@lru_cache(maxsize=500)  # many writes can save the same object
def _keys(source: Source, brace: int) -> list[tuple[str, int]]:
    """The keys of the object that starts at `brace`: (name, where its value starts)."""
    found = []
    end = source.pairs.get(brace, brace)
    position, begin = brace + 1, brace + 1
    while position <= end and end > brace and len(found) < MAX_KEYS:
        char = source.bare[position]
        if position < end and char in "([{":
            position = source.pairs.get(position, position)
        elif char == "," or position == end:
            part = source.code[begin:position]
            key = re.match(
                r"""\s{0,200}["']?(\.\.\.)?([\w$]{1,80})["']?\s{0,20}(:\s{0,200})?""", part
            )
            if key:
                value = key.end() if key[3] else key.start(2)  # { plan } is { plan: plan }
                found.append(("..." if key[1] else key[2], begin + value))
            begin = position + 1
        position += 1
    return found


def _object_at(source: Source, position: int, scope: int) -> list[tuple[str, str]]:
    """The keys and values of the object at `position`: {...}, [{...}] or a variable."""
    code = source.code
    start = re.compile(r"[\s\[]{0,200}").match(code, position).end()
    if not code.startswith("{", start):
        name = re.compile(r"[A-Za-z_$][\w$]{0,60}").match(code, start)
        if not name:
            return []
        declared = re.compile(
            rf"\b(?:const|let)\s{{1,9}}{re.escape(name[0])}\b[^=\n]{{0,80}}=\s{{0,9}}\{{"
        )
        found = declared.search(code, scope, position)
        if not found:
            return []
        start = found.end() - 1
    keys = _keys(source, start)
    if not keys:
        return []
    ends = [at for _, at in keys[1:]] + [source.pairs.get(start, start)]
    values = []
    for (key, at), end in zip(keys, ends, strict=True):
        value = code[at : min(end, at + 300)]
        # Cut off the next key: `"paid", paidAt: ` -> `"paid"`.
        value = re.sub(r",\s{0,200}[\"']?[\w$.]{0,80}[\"']?\s{0,20}:?\s{0,200}$", "", value)
        values.append((key, value.strip().rstrip(",")))
    return values


# --- Functions, and who can call them ----------------------------------------------------

# Payment providers send a POST. These are for something else.
OTHER_METHODS = {"GET", "PUT", "PATCH", "DELETE"}
_ROUTE = re.compile(r"(?:^|/)(?:route\.\w+$|pages/api/|supabase/functions/)")
_PAGE = re.compile(r"(?:^|/)(?:app/(?:.*/)?(?:page|layout)\.\w+$|pages/)")
_BROWSER_ONLY = re.compile(r"\b(?:useState|useEffect|useRouter)\s{0,9}[(<]|\bonClick=")
_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\s{0,9}\(")
_METHOD_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]{0,60})\.[\w$]{1,60}\(")
_PASSED = re.compile(r"[(,]\s{0,9}([A-Za-z_$][\w$]{0,60})\s{0,9}(?=[,)])")
_NOT_APP_CODE = re.compile(r"(?:^|/)scripts/|seed\.\w+$")  # and test code
MAX_WAYS = 50  # different sets of middleware before one function; only matters in hostile files


@dataclass(frozen=True)
class Function:
    """One top-level declaration of one file."""

    path: str
    source: Source
    piece: Piece
    routes: tuple[Route, ...] = ()  # what it answers in an Express, Hono or Fastify app

    @property
    def text(self) -> str:
        return self.source.code[self.piece.start : self.piece.end]

    @property
    def key(self) -> tuple[str, int, int]:
        # Also the end: the empty piece before the first declaration can start at the same place.
        return self.path, self.piece.start, self.piece.end


def functions(repo: Repo) -> Iterator[Function]:
    routes, tests = routes_of(repo), test_files(repo)

    def for_admins(route: Route) -> bool:
        return route.is_admin or routes.guard_level(route) is Level.ADMIN

    for path, text in repo.files.items():
        if is_code(path) and path not in tests and not _NOT_APP_CODE.search(path):
            source = parse(text)
            for piece, handles in routes.pieces(path):
                # Only an admin can start these, or threat 1 says that there is no check.
                if not handles or not all(map(for_admins, handles)):
                    yield Function(path, source, piece, handles)


def called(repo: Repo, function: Function, methods: bool = False) -> Iterator[Function]:
    """The functions of this repo that this function calls.

    With `methods`, orderService.finish(id) leads to all of orderService. That is right for "who
    can reach this code?", but a check in another method proves nothing.
    """
    names = _CALL.findall(function.text)
    if methods and not function.routes:
        names += _METHOD_CALL.findall(function.text)
    if is_entry(function):  # export const POST = withAuth(handler)
        names += _PASSED.findall(function.text)
    for name in list(dict.fromkeys(names))[:60]:
        found = find_declaration(repo, function.path, name)
        if found:
            other = Function(found[0], parse(repo.files[found[0]]), found[1])
            if other.key != function.key:
                yield other
    for call in _helpers(repo, function):  # storage.getOrder(id)
        yield Function(call.path, parse(repo.files[call.path]), call.piece)


def _helpers(repo: Repo, function: Function) -> list[HelperCall]:
    """The calls to a method or an inner function, which find_declaration doesn't know."""
    if not function.routes:
        return []
    place = function.path, function.piece.start, function.piece.end
    return list(helper_calls(repo, *place))[:60]


def helper_texts(repo: Repo, function: Function) -> list[tuple[Route | None, str]]:
    """For each way to this function: (its route, the code of what it calls and of what runs
    before it on that way).

    A router that is mounted twice can have a check on one way and none on the other. So a check
    counts only if every one of these texts has it. A function without routes has one text.
    """
    calls = [(call.path, call.piece) for call in _helpers(repo, function)]
    ways: dict[tuple, Route | None] = {}  # what runs before the handler -> a route with that
    for route in function.routes:
        ways.setdefault(route.guards, route)
    # Those with the least before them come first: a check is most likely to be missing there.
    fewest = sorted(ways.items(), key=lambda way: len(way[0]))[:MAX_WAYS] or [((), None)]
    found: dict[tuple[str, int, int], list[tuple[str, Piece]]] = {}  # guard -> its code
    texts = []
    for guards, route in fewest:
        pieces = list(calls)
        for place in guards:
            if place not in found:
                path, start, end = place
                name = re.compile(r"[\w.]{1,99}").match(parse(repo.files[path]).bare, start, end)
                found[place] = [(path, Piece("", start, end, False, False))]
                found[place] += definitions(repo, path, name[0]) if name else []
            pieces += found[place]
        code = (parse(repo.files[p]).code[q.start : q.end] for p, q in pieces)
        texts.append((route, "\n".join(code)))
    return texts


def all_writes(repo: Repo, function: Function) -> list[Write]:
    """The writes in a function, and for a route also those one call away: in storage.markPaid(id).

    Those get the values and the place of the call, so they read as if they were in the route.
    """
    found = writes(function.source, function.piece.start, function.piece.end)
    for call in _helpers(repo, function):
        helper, piece = parse(repo.files[call.path]), call.piece
        given = {
            name: function.source.code[slice(*place)] for name, place in call.arguments.items()
        }
        for write in writes(helper, piece.start, piece.end)[:20]:
            fields = [(column, given.get(value, value)) for column, value in write.fields]
            saved = _WHOLE.search(helper.code, write.start, write.end + 1)
            copied = [value for column, value in write.fields if column == "..."]
            for name in copied + ([saved[1]] if saved else []):
                if name in call.arguments:  # .set(updates) or .set({ ...updates })
                    at = call.arguments[name][0]
                    fields += _object_at(function.source, at, function.piece.start)
            found.append(replace(write, start=call.start, end=call.start, fields=fields))
    return found[:MAX_WRITES]


_WHOLE = re.compile(r"\.(?:set|values)\(\s{0,99}(\w{1,60})\s{0,99}\)")


def in_browser(function: Function) -> bool:
    source = function.source
    if function.routes:
        return False
    if source.is_client or (_has_browser_firebase(source) and not is_entry(function)):
        return True
    hooks = function.path.endswith((".tsx", ".jsx")) and _has_hooks(source)
    return bool(hooks) and not _ROUTE.search(function.path)


@lru_cache(maxsize=500)
def _names_exported_later(source: Source) -> frozenset[str]:
    """`handler` for `export default handler` and for `export { handler as POST }`."""
    names = re.findall(r"\bexport\s++default\s++([\w$]{1,60})", source.bare)
    for block in re.findall(r"\bexport\s{0,9}\{([^{}]{0,500})\}", source.bare):
        names += [part.split()[0] for part in block.split(",") if part.strip()]
    return frozenset(names)


@lru_cache(maxsize=500)
def _has_hooks(source: Source) -> bool:
    return bool(_BROWSER_ONLY.search(source.bare))


@lru_cache(maxsize=500)
def _has_browser_firebase(source: Source) -> bool:
    """firebase/firestore is made for the browser. A server uses firebase-admin/firestore."""
    return any(origin == "firebase/firestore" for _, origin in source.imports.values())


@lru_cache(maxsize=20_000)
def is_entry(function: Function) -> bool:
    """Can a visitor start this function by opening an address or sending a request?"""
    path, source, piece = function.path, function.source, function.piece
    text = function.text
    if function.routes or "createServerFn" in text:
        return True
    if (
        re.search(r"""^[ \t]{0,200}["']use server["']""", text, re.M)
        and not source.is_server_actions
    ):
        return True
    exported = piece.exported or bool(piece.name and piece.name in _names_exported_later(source))
    if source.is_server_actions:
        return exported
    if _ROUTE.search(path):
        return exported or "serve(" in text
    return bool(_PAGE.search(path)) and exported


def reached_from(repo: Repo, every: list[Function]) -> dict[tuple[str, int, int], list[Function]]:
    """For each helper, the functions that a visitor can start and that lead to it."""
    reached: dict[tuple[str, int, int], list[Function]] = {}
    for entry in [f for f in every if is_entry(f)][:2_000]:
        todo, seen = [(entry, 0)], {entry.key}
        while todo:
            function, depth = todo.pop()
            for other in called(repo, function, methods=True) if depth < 3 else ():
                if other.key not in seen and len(seen) < 100:
                    seen.add(other.key)
                    reached.setdefault(other.key, []).append(entry)
                    todo.append((other, depth + 1))
    return reached


# --- What came from the request, and what proves a payment -------------------------------

_DECLARED = re.compile(
    r"\b(?:const|let)\s{1,9}(\{[^{}=]{1,300}\}|[\w$]{1,60})(?:\s{0,9}:[^=\n]{1,100})?"
    r"\s{0,9}=\s{0,99}([^;\n]{1,200})"
)
_FROM_REQUEST = re.compile(
    r"""^(?:await\s{1,9})?\(?(?:await\s{1,9})?
        (?:(?:String|Number|Boolean|parseInt|JSON\.parse|new\ URL(?:SearchParams)?)\(\s{0,9})?
        ([A-Za-z_$][\w$]{0,60})""",
    re.VERBOSE,
)
_HONO = re.compile(r"(?:await\s)?\(?(?:await\s)?(?:c|ctx|context)\.req\.")
_REQUEST = {"request", "req", "searchParams", "params", "body", "formData", "input", "query"}
_PARAMETERS = re.compile(r"\bfunction\b[^()]{0,100}\(([^()]{0,300})\)")


def request_names(function: Function) -> set[str]:
    """The names in this function whose value the visitor chooses."""
    text = function.text
    names = set(_REQUEST)
    is_action = function.source.is_server_actions or '"use server"' in text
    parameters = _PARAMETERS.search(text) if is_action and is_entry(function) else None
    if "createServerFn" in text:  # .handler(async ({ data }) => ...)
        names.add("data")
    if parameters:  # a server action's parameters are sent by the browser
        names |= set(re.findall(r"(\w{1,60})\s{0,9}(?=[,:=}]|$)", parameters[1]))
    for match in list(_DECLARED.finditer(text))[:300]:
        value = _FROM_REQUEST.match(match[2])
        if value and (value[1] in names or _HONO.match(match[2])):
            names |= set(re.findall(r"[\w$]{1,60}", match[1]))
    return names


def parameter_names(function: Function) -> set[str]:
    return set(re.findall(r"\w{1,60}", function.text.split("{")[0]))


def root(value: str) -> str:
    """`body` for `body.items?.[0]`, "" for a text or number."""
    match = re.match(r"(?:await\s{1,9})?([A-Za-z_$][\w$]{0,60})", value)
    return match[1] if match else ""


_SIGNED = re.compile(
    r"""\bconstructEvent(?:Async)?\s{0,9}\( | \b(?:timingSafeEqual|createHmac)\s{0,9}\(
      | \bwebhooks\.unmarshal\s{0,9}\( | verify-webhook-signature | \bverification_status\b
      | [!=]==?\s{0,9}(?:`Bearer\ \$\{)?process\.env\.\w{0,40}SECRET""",
    re.VERBOSE,
)
# The provider's answer says what happened. Not "paid": that is what our own order says.
_STATUS = re.compile(
    r"""(?<![\w$.])([A-Za-z_$][\w$]{0,60})(?:\??\.[\w$]{1,60}){0,5}\??\.
        (?:payment_status\b
          |status\s{0,9}[!=]==?\s{0,9}["'](?i:succeeded|complete|completed|captured|approved)["'])""",
    re.VERBOSE,
)
_UNPACKED = re.compile(
    r"\{[^{}=]{0,200}\b(?:payment_status|status)\b(?:\s{0,9}:\s{0,9}(\w{1,60}))?"
    r"[^{}=]{0,200}\}\s{0,9}=\s{0,9}await\s{1,9}"
    r"[\w$.]{1,100}\.(?:retrieve|get|capture)\("
)
# "paid" counts only on an answer that was just fetched from a payment provider.
_PROVIDER_ANSWER = re.compile(
    r"\b(?:const|let)\s{1,9}(\w{1,60})\s{0,9}=\s{0,9}await\s{1,9}"
    r"(?i:\w{0,20}(?:stripe|paypal|paddle|lemon|razorpay|polar|mollie|provider|gateway))[\w$.]{0,80}\("
)
# Helpers whose name says they check: trusted only if their code is not in the repo.
_PROOF_NAME = re.compile(
    r"(?<![\w$])(?i:verify|validate|isvalid|confirm|check|assert|ensure|require|is|has)\w{0,30}?"
    r"(?i:payment|paid|signature|webhook|checkout|purchase|transaction|subscri)\w{0,30}\s{0,9}\("
)
# requireAdmin() asks who is there. getSupabaseAdmin() is only a database client.
_STAFF = re.compile(
    r"(?<![\w$])(?!\w{0,60}(?i:supabase|client|firebase|database))(?:(?:require|is|assert|ensure|check|verify)\w{0,20}(?:Admin|Staff)\w{0,20}|get(?:Current)?(?:Admin|Staff)(?:User|Session)?)\s{0,9}\("
    r"|\bisAdmin\b(?!\s{0,9}:)|\brole\s{0,9}[!=]==?\s{0,9}[\"'\w.]{0,20}(?i:admin|staff|owner)"
)
_FREE = re.compile(
    r"(?i:total|amount|price|cost)\w{0,20}\s{0,9}(?:===?|<=)\s{0,9}0\b(?![^;{}\n]{0,200}\)\s{0,99}\{?\s{0,99}(?:return|throw)\b)"
)
_FROM_DATABASE = re.compile(
    r"\.from\(|\.find(?:Unique|First|Many|One|ById)|\.collection\(|\bdb\.|\bprisma\."
)


_AWAITED = re.compile(r"await\s{1,9}([\w$.]{1,100})\(")
_PROVIDER = re.compile(
    r"(?i)stripe|paypal|paddle|lemon|razorpay|polar|mollie|provider|gateway|fetch\(|\.retrieve\("
)


class Proofs:
    """Does a function, or a helper it calls, make sure that a payment really happened?

    Answers for one repo, and remembers the answers. With `webhook=True`, everything a function
    is given counts as sent by the visitor: until the signature is checked, it is.
    """

    def __init__(self, repo: Repo, webhook: bool = False) -> None:
        self.repo, self.webhook = repo, webhook
        self._known: dict[tuple[tuple[str, int, int], int], bool] = {}

    def has(self, function: Function, depth: int = 0) -> bool:
        key = (function.key, depth)
        if key not in self._known:
            self._known[key] = self._judge(function, depth)
        return self._known[key]

    def _judge(self, function: Function, depth: int) -> bool:
        text = function.text
        if _SIGNED.search(text) or _STAFF.search(text):
            return True
        if _FREE.search(text) and not self.webhook:
            return True
        if self._asks_provider(function):
            return True
        helpers = list(called(self.repo, function)) if depth < 2 else []
        # A function's own name proves nothing: `function confirmPayment(`.
        readable = {helper.piece.name for helper in helpers} | {function.piece.name}
        if any(m[0].split("(")[0].strip() not in readable for m in _PROOF_NAME.finditer(text)):
            return True
        return any(self.has(helper, depth + 1) for helper in helpers)

    def _loads_our_row(self, function: Function, value: str) -> bool:
        """`await getOrder(id)`: a helper of this repo that only reads our own database."""
        call = _AWAITED.match(value)
        for path, piece in definitions(self.repo, function.path, call[1]) if call else ():
            text = parse(self.repo.files[path]).code[piece.start : piece.end]
            if _FROM_DATABASE.search(text) and not _PROVIDER.search(text):
                return True
        return False

    def _asks_provider(self, function: Function) -> bool:
        """Does it look at the status in the payment provider's own answer?"""
        text = function.text
        theirs = request_names(function)  # `body.payment_status` proves nothing
        if self.webhook:
            theirs |= parameter_names(function)
        for match in list(_DECLARED.finditer(text))[:300]:
            value = text[match.start(2) : match.start(2) + 300].split(";")[0]
            if _FROM_DATABASE.search(value) or self._loads_our_row(function, value):  # nor our row
                theirs |= set(re.findall(r"[\w$]{1,60}", match[1]))
        if any(m[1] not in theirs for m in _STATUS.finditer(text)):
            return True
        for answer in list(_PROVIDER_ANSWER.finditer(text))[:20]:
            # const subscription = session.subscription
            part = re.search(rf"\bconst\s+(\w{{1,60}})\s?=\s?{answer[1]}\??\.\w{{1,60}};", text)
            names = f"(?:{answer[1]}|{part[1]})" if part else answer[1]
            paid = rf"\b{names}\??\.status\s{{0,9}}[!=]==?\s{{0,9}}[\"'](?:paid|active)[\"']"
            if re.search(paid, text):
                return True
        unpacked = _UNPACKED.search(text)
        if not unpacked:
            return False
        # const { payment_status: state } = await ...; then state must be looked at
        name = unpacked[1] or r"(?:payment_status|status)"
        return bool(re.search(rf"\b{name}\b\s{{0,9}}[!=]=", text[unpacked.end() :]))
