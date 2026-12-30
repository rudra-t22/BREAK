"""What must be true about the visitor before a piece of Python runs, and what does it do?

This walks through a function like Python does. At `if not user: abort(401)` it notes that
everything after it needs a login. At each change of the database it writes down what is known
about the visitor at that place. The code is only read, never run.

`kind()` says what a value is:
  visitor   the person who is asking, or their number
  mine      something that was made or found with the visitor: "my orders"
  token     a password or token that came with the request; it proves nothing until it is checked
  row       another row of the database
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Opens
from breaksec.doors._python_app import Assignment, PythonApp, targets
from breaksec.doors._python_gate import (
    CERTAIN,
    LOGIN,
    OPEN,
    PERSONAL,
    UNSURE,
    Gate,
    both,
    either,
)

_KINDS = ("visitor", "mine", "token", "row")  # the most telling first
_DEPTH = 5  # how many functions deep we follow calls
_MAX_STEPS = 3_000_000  # for the whole app, so that a hostile repo stays quick
_DOOR_STEPS = 60_000  # for one door, so that one strange function doesn't hide the others
_MAX_CHAIN = 100  # a(1).b(2).c(3)... has this many parts at most
# Parts of the request that tell which door it is
_DOOR = {
    "method": re.compile(r"(^|\.)request\.method$"),
    "url": re.compile(r"(^|\.)request\.(path|path_info|full_path|url\.path)$"),
    "endpoint": re.compile(r"(^|\.)(request\.endpoint|url_name|view_name)$"),
    "blueprint": re.compile(r"(^|\.)request\.blueprint$"),
    "action": re.compile(r"^self\.action$"),
}


class TooMuchCode(Exception):
    pass


@dataclass(frozen=True)
class Act:
    """One thing that the code does with stored data."""

    does: Does
    gate: Gate
    personal: bool = False
    log: bool = False  # it only writes down what happened


@dataclass(frozen=True)
class Env:
    """The door through which the code is reached, for tests like `request.method == "POST"`."""

    method: str = ""
    url: str = ""
    endpoint: str = ""  # its name in Flask or Django
    action: str = ""  # Django REST framework: "list", "destroy"
    around: ast.ClassDef | None = None  # the class of the door itself, not of a parent class


@dataclass
class Story:
    """What we know after reading a function."""

    returns: list[tuple[ast.expr | None, Gate]] = field(default_factory=list)
    acts: list[Act] = field(default_factory=list)
    reached: list[Gate] = field(default_factory=list)  # at each call of the watched name
    passes: Gate = OPEN  # proven if the function comes to an end, whatever it returns
    truthy: Gate = OPEN  # proven if it returns something else than None or False
    kind: str = ""  # what the result is


def _first(kinds: Iterable[str]) -> str:
    return min((k for k in kinds if k), key=_KINDS.index, default="")


class Reader:
    """Reads functions, and remembers what it has read."""

    def __init__(self, app: PythonApp) -> None:
        self.app = app
        self.steps = 0
        self.next_door()
        self._known: dict[tuple, Story] = {}
        # `g.person`, if the function that sets it looks at the session or a token
        self.request_fields = {
            node.attr
            for tree in app.trees.values()
            for function in t.functions(tree)
            if t.names(function) & w.SIGN_IN_DATA
            for node in t.walk(function)
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)
            if t.dotted(node.value) in ("g", "request", "request.state")
            if not w.NOT_A_PERSON.search(node.attr)
        }

    def next_door(self) -> None:
        self.door_steps = self.steps + _DOOR_STEPS

    def step(self) -> None:
        self.steps += 1
        if self.steps > _MAX_STEPS or self.steps > self.door_steps:
            raise TooMuchCode

    def read(
        self,
        path: str,
        function: t.Function,
        kinds: dict[str, str] | None = None,
        env: Env = Env(),
        watch: str = "",
        depth: int = 0,
    ) -> Story:
        """`kinds`: what the parameters hold. `watch`: note what is proven where this is called."""
        kinds = kinds or {}
        key = (id(function), tuple(sorted(kinds.items())), env, watch)
        if key not in self._known:
            self._known[key] = Story()  # for functions that call each other in a circle
            try:
                self._known[key] = Reading(self, path, kinds, env, watch, depth).run(function)
            except BaseException:
                del self._known[key]  # half a story would look like "no check"
                raise
        return self._known[key]

    def refuses(self, path: str, nodes: Iterable[ast.AST], how=w.refuses) -> bool:
        """Does this code send people away, also with `raise no_login()` from a helper?"""
        nodes = list(nodes)
        if how(nodes):
            return True
        for node in nodes:
            call = getattr(node, "exc", None) or getattr(node, "value", None)
            if isinstance(node, ast.Raise | ast.Return | ast.Expr) and isinstance(call, ast.Call):
                found = self.app.find(path, t.dotted(call))
                if found and isinstance(found[1], t.Function) and how(t.walk(found[1])):
                    return True
        return False

    def proof(self, path: str, function: t.Function, story: Story) -> Gate:
        """What is proven if this check lets somebody pass? It may have a way out that we can't
        explain, for guests or for development: then it is no open door, but we are not sure."""
        if story.passes.opens is not Opens.EVERYONE or not self.refuses(path, t.walk(function)):
            return story.passes
        ways_out = [value for value, gate in story.returns if gate.opens is Opens.EVERYONE]
        if story.kind and all(getattr(v, "value", None) in (None, False) for v in ways_out):
            return story.passes  # `if not token: return None`: here a login is optional
        return replace(UNSURE, personal=story.passes.personal)


class Reading:
    """One function, read once."""

    def __init__(self, reader, path, kinds, env, watch="", depth=0) -> None:
        self.reader, self.app, self.path = reader, reader.app, path
        self.env, self.watch, self.depth = env, watch, depth
        self.scope: dict[str, str] = dict(kinds)  # what each variable holds
        self.tests: dict[str, ast.expr] = {}  # is_owner = a == b: what the variable stands for
        self.story = Story()
        self.around = env.around  # the class that `self` belongs to
        self.written_in: ast.ClassDef | None = None
        self.cursors: dict[str, str] = {}  # cur.execute(..): whose rows does `cur` hold now?
        self.commits: list[Gate] = []
        self.kinds: dict[int, str] = {}
        self.stores = False  # a changed object only matters if it is stored

    def run(self, function: t.Function) -> Story:
        self.stores = bool(t.names(function) & {"commit", "save", "flush", "add", "merge"})
        self.written_in = self.app.class_of.get(id(function))
        self.around = self.around or self.written_in
        story = self.story
        if end := self.block(function.body, OPEN):
            story.returns.append((None, end))
        story.passes = either(g for _, g in story.returns)
        story.truthy = either(
            both(g, self.proves(v, True))
            for v, g in story.returns
            if v and self.decide(v) is not False
        )
        writes = any(a.does in (Does.CHANGES, Does.DELETES) for a in story.acts)
        # A helper that opens the database and commits (`yield cursor`) changes nothing itself.
        if (
            self.commits
            and not writes
            and not any(isinstance(n, ast.Yield) for n in t.walk(function))
        ):
            mine = "mine" in self.scope.values()  # user.from_dict(data); db.session.commit()
            story.acts.append(Act(Does.CHANGES, either(self.commits), mine))
        return story

    # What runs after what

    def block(self, body: list[ast.stmt], gate: Gate) -> Gate | None:
        """What is proven after these statements. None if the code never gets there."""
        for statement in body:
            self.reader.step()
            gate = self.statement(statement, gate)
            if gate is None:
                return None
        return gate

    def statement(self, node: ast.stmt, gate: Gate) -> Gate | None:
        if isinstance(node, ast.If):
            return self.branch(node, gate)
        if isinstance(node, ast.Return):
            gate = self.visit(node.value, gate)
            self.story.returns.append((node.value, gate))
            self.story.kind = _first([self.story.kind, self.kind(node.value)])
            return None
        if isinstance(node, ast.Raise):
            self.visit(node.exc, gate)
            return None
        if isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                gate = self.visit(item.context_expr, gate)
                if item.optional_vars:
                    self.bind(item.optional_vars, item.context_expr, gate)
            return self.block(node.body, gate)
        if isinstance(node, ast.For | ast.AsyncFor | ast.While):
            gate = self.visit(node.test if isinstance(node, ast.While) else node.iter, gate)
            if not isinstance(node, ast.While):
                self.bind(node.target, node.iter, gate)
            self.block(node.body, gate)  # it may run zero times, so it proves nothing
            return self.block(node.orelse, gate)
        if isinstance(node, ast.Try):
            return self.attempt(node, gate)
        if isinstance(node, t.Function | ast.ClassDef):
            return gate
        if isinstance(node, Assignment):
            gate = self.visit(node.value, gate)
            for target in targets(node):
                self.bind(target, node.value, gate)
            return gate
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                gate = self.visit(child, gate)
        if isinstance(node, ast.Expr):
            if isinstance(node.value, ast.Yield):
                self.story.kind = _first([self.story.kind, self.kind(node.value.value)])
            if w.ends_request(node.value):
                return None
        return gate

    def branch(self, node: ast.If, gate: Gate) -> Gate | None:
        gate = self.visit(node.test, gate)
        known, ways = self.decide(node.test), []
        for truth, body, other in ((True, node.body, node.orelse), (False, node.orelse, node.body)):
            if known is not (not truth):
                others = [n for s in other for n in t.walk(s)]
                forbids = self.reader.refuses(self.path, others, w.forbids)
                proof = self.proves(node.test, truth, forbids)
                if proof.opens is Opens.CERTAIN:
                    # "409, you already have a shop" is no question of who may do this.
                    conflict = any(getattr(n, "value", None) == 409 for n in others)
                    proof = UNSURE if conflict else replace(proof, asked=frozenset({id(node)}))
                ways.append(self.block(body, both(gate, proof)))
        ways = [g for g in ways if g]
        return either(ways) if ways else None

    def attempt(self, node: ast.Try, gate: Gate) -> Gate | None:
        end = self.block([*node.body, *node.orelse], gate)
        # An error can come at any time, so nothing from the body is proven in a handler.
        ways = [g for g in (end, *(self.block(h.body, gate) for h in node.handlers)) if g]
        after = either(ways) if ways else None
        last = self.block(node.finalbody, after or gate)
        return after and last

    # Expressions

    def visit(self, node: ast.AST | None, gate: Gate) -> Gate:
        """Look at each call, in the order in which Python runs them."""
        if node is None or isinstance(node, ast.Lambda | ast.Constant):
            return gate
        self.reader.step()
        if isinstance(node, ast.IfExp):  # return view() if g.user else redirect("/login")
            gate = self.visit(node.test, gate)
            self.visit(node.body, both(gate, self.proves(node.test, True)))
            self.visit(node.orelse, both(gate, self.proves(node.test, False)))
            return gate
        if isinstance(node, ast.BoolOp):  # only the first part surely runs
            gate = self.visit(node.values[0], gate)
            for value in node.values[1:]:
                self.visit(value, gate)
            return gate
        if isinstance(node, ast.Call):
            return self.call(node, gate)
        for part in getattr(node, "generators", []):  # [f(x) for x in y]
            gate = self.visit(part.iter, gate)
            self.bind(part.target, part.iter, gate)
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                gate = self.visit(child, gate)
        if isinstance(node, ast.NamedExpr):
            self.bind(node.target, node.value, gate)
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            # session["user_id"] stops with an error if nobody is logged in.
            if self.kind(node) == "visitor" and not w.ALWAYS_THERE.search(self.full(node.value)):
                gate = both(gate, LOGIN)
        return gate

    def call(self, node: ast.Call, gate: Gate) -> Gate:
        """a(1).b(2).c(3) is read as one thing."""
        links = _chain(node)
        gate = self.visit(_before(links[-1]), gate)
        for link in reversed(links):
            for value in _given(link):
                gate = self.visit(value, gate)
            wrapped = any(isinstance(a, ast.Name) and a.id == self.watch for a in link.args)
            if self.watch and (t.dotted(link) == self.watch or wrapped):  # ensure_sync(view)(..)
                self.story.reached.append(gate)
            if found := self.target(link):
                inside = self.inside(link, found)
                self.story.acts += [replace(a, gate=both(gate, a.gate)) for a in inside.acts]
                gate = both(gate, self.reader.proof(*found, inside))
            elif w.CHECKS_SIGNATURE.search(t.dotted(link)):
                gate = both(gate, CERTAIN)
            elif w.CHECKS_TOKEN.search(t.dotted(link)):
                # A signed link to reset a password isn't a login.
                sent = not link.args or "token" in map(self.kind, _given(link))
                gate = both(gate, LOGIN if sent else UNSURE)
        self.act(node, links, gate)
        return gate

    def target(self, call: ast.Call) -> tuple[str, t.Function] | None:
        """The function of this repo that is called."""
        if self.depth >= _DEPTH:
            return None
        if t.dotted(call).startswith("super.") and self.written_in:
            for file, parent in self.app.parents(self.path, self.written_in)[1:]:
                if isinstance(parent, ast.ClassDef):
                    return self.app.method(file, parent, w.last(call))
            return None
        return self.app.called(self.path, call, self.around, bool(self.kind(_before(call))))

    def inside(self, call: ast.Call, found: tuple[str, t.Function]) -> Story:
        """What the called function does, with what it is given here."""
        path, function = found
        names = [a.arg for a in function.args.args]
        names = names[1:] if names[:1] in (["self"], ["cls"]) else names
        given = [*zip(names, call.args, strict=False), *((k.arg, k.value) for k in call.keywords)]
        kinds = {name: kind for name, value in given if name and (kind := self.kind(value))}
        own = t.dotted(call).startswith(("self.", "cls.", "super."))
        if not own and (kind := self.kind(_before(call))):
            kinds["self"] = kind  # current_user.follow(..) changes the visitor's own row
        env = replace(self.env, around=self.around if own else None)
        if not t.names(function) & {"path", "path_info", "endpoint", "blueprint", "url_name"}:
            env = replace(env, url="", endpoint="")  # then it is read once for all doors
        return self.reader.read(path, function, kinds, env, "", self.depth + 1)

    def bind(self, target: ast.expr, value: ast.expr, gate: Gate) -> None:
        """Remember what a variable holds, and that `boat.name = "x"` changes a row."""
        kind = self.kind(value)
        self.kinds.clear()
        if isinstance(target, ast.Tuple | ast.List | ast.Starred):
            for part in getattr(target, "elts", None) or [target.value]:
                self.bind(part, value, gate)
            return
        name = t.dotted(target)
        if isinstance(target, ast.Name):
            self.scope[name] = kind
            self.tests[name] = value
            return
        if not name or re.match(r"(session|request|g|st)\.", name):
            return
        root = target.value
        if isinstance(target, ast.Subscript) and self.kind(root) != "visitor":
            return  # a dict, or a table in memory
        while isinstance(root, ast.Attribute | ast.Subscript) and self.kind(root) != "row":
            root = root.value
        held, holder = self.kind(root), t.dotted(root)
        if kind in ("visitor", "mine") and held in ("", "row") and not w.DONE_BY.search(name):
            self.scope[holder] = "mine"  # item.author = request.user
            held = held and "mine"
        if held and (self.stores or holder == "self"):
            self.story.acts.append(Act(Does.CHANGES, gate, held != "row"))
        self.kinds.clear()

    # Who is that?

    def full(self, node: ast.AST) -> str:
        """The full name if it comes from a library: "flask_login.current_user"."""
        name = t.dotted(node)
        if not name or name.split(".")[0] in self.scope:
            return name
        return self.app.library_name(self.path, name) or name

    def kind(self, node: ast.AST | None) -> str:
        if node is None or isinstance(node, ast.Constant | ast.Lambda):
            return ""
        if id(node) not in self.kinds:  # remembered until a variable changes
            self.reader.step()
            self.kinds[id(node)] = self.find_kind(node)
        return self.kinds[id(node)]

    def find_kind(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name | ast.Attribute):
            before = getattr(node, "value", None)
            found = self.known(node) or (before and self.from_request(before, node.attr))
            return found or self.kind(before)
        if isinstance(node, ast.Subscript):
            return self.from_request(node.value, t.text_of(node.slice)) or self.kind(node.value)
        if isinstance(node, ast.Call):
            return self.call_kind(node)
        parts = [n for n in ast.iter_child_nodes(node) if isinstance(n, ast.expr)]
        parts += [g.iter for g in getattr(node, "generators", [])]
        found = _first(map(self.kind, parts))
        same = ast.BoolOp | ast.IfExp | ast.Await | ast.Starred | ast.NamedExpr | ast.FormattedValue
        return "mine" if found == "visitor" and not isinstance(node, same) else found

    def known(self, node: ast.Name | ast.Attribute) -> str:
        """A variable, or a name that always means the visitor, such as request.user."""
        name = t.dotted(node)
        if name in self.scope:
            return self.scope[name]
        if name in ("self.object", "self.get_object"):
            return "row"
        if name.split(".")[0] in self.scope and name.split(".")[0] != "request":
            return ""
        full = self.full(node)
        first, _, last = full.removeprefix("flask.").removeprefix("self.").rpartition(".")
        own = first in ("g", "request", "request.state") and last in self.reader.request_fields
        if own or w.VISITOR.search(full):
            return "visitor"
        return "token" if re.search(r"(^|\.)request\.(auth|authorization)$", full) else ""

    def from_request(self, source: ast.expr, word: str) -> str:
        """session["user_id"] is the visitor, request.headers["Authorization"] a token."""
        name = self.full(source)
        if w.SESSION.search(name) and name.split(".")[0] not in self.scope:
            return "visitor" if w.PERSON_KEY.search(word) else ""
        sent = re.search(r"(^|\.)(cookies|headers)$", name)
        return "token" if sent and w.TOKEN_WORD.search(word) else ""

    def call_kind(self, node: ast.Call) -> str:
        last, before = w.last(node), _before(node)
        if last in ("get", "pop") and before and node.args:
            if found := self.from_request(before, t.text_of(node.args[0])):
                return found
        if t.dotted(node) == "self.get_object" and not self.target(node):
            return self.known(node.func)
        if last == "getattr" and len(node.args) > 1:  # getattr(g, "user", None)
            return self.known(ast.Attribute(node.args[0], t.text_of(node.args[1]), ast.Load()))
        if found := self.target(node):
            kind = self.inside(node, found).kind
            return kind or ("visitor" if w.CURRENT_USER.search(last) else "")
        full = self.full(node.func)
        given = [self.kind(k) for k in _given(node)]
        if w.CHECKS_SIGNATURE.search(full):
            return ""
        if w.GIVES_VISITOR.search(full) or w.VISITOR.search(full):
            return "visitor" if not node.args or "token" in given else ""
        if w.CONVERSIONS.match(last):  # str(user.id), token.strip()
            return _first([*given, self.kind(before)])
        links = _chain(node)
        base = self.kind(_before(links[-1]))
        given = [
            self.kind(value)
            for link in links
            for value in [*link.args, *_owners(link)]
        ]  # fmt: skip
        if last.startswith("fetch") and not any(given):
            return self.cursors.get(t.dotted(before), "row")
        if last.endswith(("Form", "Serializer")):  # OrderForm(instance=order) is that order
            return self.kind(t.keyword(node, "instance"))
        if last[:1].isupper():  # TokenData(**claims) still is the visitor, Order(user=me) is not
            return "visitor" if set(given) == {"visitor"} and not node.keywords[1:] else (
                "mine" if {"visitor", "mine"} & set(given) else "")  # fmt: skip
        if "visitor" in given and self.finds_visitor(links):
            return "visitor"
        if base == "visitor" and not _first(given):
            deep = t.dotted(node).count(".") - t.dotted(self.visitor_part(node)).count(".")
            return "visitor" if deep <= 1 else "mine"  # user.to_dict(), user.orders.all()
        kind = _first([*given, base])
        # Session.objects.get(token=token) is the visitor
        kind = {"visitor": "mine", "token": "visitor"}.get(kind, kind)
        return kind or ("row" if any(map(w.reads, links)) else "")

    def visitor_part(self, node: ast.AST) -> ast.AST:
        """request.user in request.user.orders.all()"""
        while isinstance(node, ast.Call | ast.Attribute | ast.Subscript):
            if isinstance(node, ast.Attribute) and self.known(node) == "visitor":
                break
            node = node.func if isinstance(node, ast.Call) else node.value
        return node

    def finds_visitor(self, links: list[ast.Call]) -> bool:
        """User.query.get(session["user_id"]) is the visitor. Orders with that user are not."""
        if w.last(links[0]) in ("all", "filter", "filter_by", "paginate"):
            return False
        keys, words = set(), set(t.dotted(links[0]).split("."))  # user_id, and User
        for link in links:
            for sql in filter(None, map(w.sql_text, link.args)):
                columns = w.SQL_WHERE.findall(sql.lower().partition(" where ")[2])
                if len(columns) != 1:
                    return False
                keys.update(columns)
                words.update(w.SQL_TABLE.findall(sql))
            pairs = [(k.arg or "", k.value) for k in link.keywords]
            if w.last(link) in ("get", "document", "get_or_404", "find_by_id"):
                pairs += [("id", a) for a in link.args[-1:]]
            elif w.last(link) == "eq" and len(link.args) == 2:
                pairs.append((t.text_of(link.args[0]), link.args[1]))
            for part in (n for a in link.args for n in ast.walk(a)):
                if isinstance(part, ast.Compare) and isinstance(part.ops[0], ast.Eq):
                    pairs.append((t.last_name(part.left), part.comparators[0]))
                elif isinstance(part, ast.Dict):
                    pairs += zip(map(t.text_of, part.keys), part.values, strict=True)
                words.add(t.text_of(part) or getattr(part, "id", "") or getattr(part, "attr", ""))
            keys.update(key for key, value in pairs if self.kind(value) == "visitor")
        if keys & {"id", "pk", "_id", "uid"}:
            return True
        person = any(map(w.PERSON_MODEL.search, words - {"user", "email"}))
        return person and any(map(w.PERSON_FIELD.search, keys))

    # What does it do?

    def act(self, node: ast.Call, links: list[ast.Call], gate: Gate) -> None:
        if w.last(node) in ("commit", "flush"):
            self.commits.append(gate)
            return
        values = [v for link in links for v in [*link.args, *_owners(link)]]
        kinds = {self.kind(_before(links[-1])), *map(self.kind, values)}
        sql = next((s for link in links for s in map(w.sql_text, link.args) if s), "")
        personal = bool({"visitor", "mine"} & kinds) and not w.DONE_BY.search(sql)
        if "execute" in w.last(node):
            self.cursors[t.dotted(_before(node))] = "mine" if personal else "row"
        rows = ("row", "mine", "visitor")
        found = [d for x in links if (d := w.does(x, self.kind(_before(x)) in rows, sql))]
        if not found or (set(found) == {Does.READS} and self.kind(node) == "visitor"):
            return  # to look up the visitor is part of the login
        names = {n for a in node.args for n in t.names(a)}
        log = bool(w.LOGS.search(f"{t.dotted(node)} {sql} {' '.join(names)}"))
        self.story.acts.append(Act(max(found, key=list(Does).index), gate, personal, log))

    # What does a test prove?

    def door_part(self, node: ast.AST) -> str:
        """Is this value the address, the method or the name of the door?"""
        if isinstance(node, ast.Name):
            node = self.tests.get(node.id, node)  # path = request.path
        name = re.sub(r"\.(lower|rstrip|strip)$", "", t.dotted(node))
        return next((part for part, found in _DOOR.items() if found.search(name)), "")

    def decide(self, test: ast.expr) -> bool | None:
        """The answer to a question about the door itself, such as `request.method == "POST"`."""
        self.reader.step()
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            answer = self.decide(test.operand)
            return None if answer is None else not answer
        if isinstance(test, ast.BoolOp):
            answers = [self.decide(v) for v in test.values]
            stops = isinstance(test.op, ast.Or)  # one True decides an `or`, one False an `and`
            if stops in answers:
                return stops
            return None if None in answers else not stops
        if isinstance(test, ast.Constant):
            return bool(test.value)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            value, wanted = self.door_value(test.left), self.constants(test.comparators[0])
            if not value or "<" in value or wanted is None:
                return None
            if isinstance(test.ops[0], ast.Eq | ast.In):
                return value in wanted
            return value not in wanted if isinstance(test.ops[0], ast.NotEq | ast.NotIn) else None
        if isinstance(test, ast.Call) and w.last(test) == "startswith" and test.args:
            value, starts = self.door_value(_before(test)), self.constants(test.args[0])
            if not value or starts is None:
                return None
            fixed = value.partition("<")[0]  # /items/<id>
            if fixed.startswith(tuple(starts)):
                return True
            return None if fixed != value and any(s.startswith(fixed) for s in starts) else False
        form = re.search(
            r"\.(validate_on_submit|is_valid|is_submitted|POST|FILES)$", t.dotted(test)
        )
        return False if form and self.env.method == "GET" else None

    def door_value(self, node: ast.expr) -> str:
        """What `request.method` or `request.path` is for this door, or "" if we don't know."""
        part = self.door_part(node)
        if part == "blueprint":
            return self.env.endpoint.rpartition(".")[0]
        return getattr(self.env, part) if part else ""

    def constants(self, node: ast.expr | None, depth: int = 0) -> list[str] | None:
        """["/login", "/signup"], also if it is written in another place."""
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            found = [self.app.text(self.path, e) for e in node.elts]
            return None if None in found else found
        if (text := self.app.text(self.path, node)) is not None:
            return [text]
        if isinstance(node, ast.Call) and node.args:  # frozenset([..])
            return self.constants(node.args[0], depth + 1) if depth < 3 else None
        name = t.dotted(node) if isinstance(node, ast.Name | ast.Attribute) else ""
        if name.endswith("SAFE_METHODS"):
            return ["GET", "HEAD", "OPTIONS"]
        if not name or depth > 2:
            return None
        if name.startswith("self.") and self.around:
            there = self.app.attribute(self.path, self.around, name[5:])
        else:
            there = (self.path, self.tests[name]) if name in self.tests else None
            there = there or self.app.find(self.path, name)
        return self.constants(there[1], depth + 1) if there else None

    def proves(self, test: ast.expr, truth: bool, forbids: bool = False, depth: int = 0) -> Gate:
        """What do we know about the visitor if this test is true (or false)? `forbids`: the
        others get the answer "403, not allowed"."""
        self.reader.step()
        if depth > 12 or self.decide(test) is not None:
            return OPEN
        if isinstance(test, ast.Await | ast.NamedExpr):
            return self.proves(test.value, truth, forbids, depth + 1)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.proves(test.operand, not truth, forbids, depth + 1)
        if isinstance(test, ast.BoolOp):
            # A part that has the other answer for this door is no way in.
            parts = [v for v in test.values if self.decide(v) is not (not truth)]
            gates = [self.proves(v, truth, forbids, depth + 1) for v in parts]
            return both(*gates) if isinstance(test.op, ast.And) == truth else either(gates)
        asked = {
            self.door_part(n) for n in ast.walk(test) if isinstance(n, ast.Name | ast.Attribute)
        }
        if asked & {"url", "endpoint", "blueprint"}:
            return UNSURE  # this may be a list of pages that are open, or closed
        if isinstance(test, ast.Compare):
            return self.compared(test, truth, forbids, depth) if len(test.ops) == 1 else OPEN
        if isinstance(test, ast.Name) and test.id in self.tests:
            value = self.tests[test.id]
            if not isinstance(value, ast.Name | ast.Constant):
                found = self.proves(value, truth, forbids, depth + 1)
                if found != OPEN:
                    return found
        if isinstance(test, ast.Call):
            return self.called(test, truth, forbids, depth)
        return self.is_there(test, truth, forbids)

    def is_there(self, node: ast.expr, truth: bool, forbids: bool) -> Gate:
        """`if user`, `if user.is_admin`, `if session.get("role")`"""
        kind = self.kind(node)
        if kind == "visitor":
            return w.about_visitor(self.detail(node), truth, forbids)
        if kind == "mine" and forbids and any(map(w.ROLE.search, t.names(node))):
            return UNSURE  # missing = [p for p in permissions if not user.can(p)]
        return PERSONAL if kind == "mine" and truth else OPEN

    def detail(self, node: ast.expr) -> str | None:
        """Which detail of the visitor is this? "" for the visitor, and None for an object that is
        there without a login too, such as Django's request.user."""
        node = node.value if isinstance(node, ast.Await) else node
        if isinstance(node, ast.Call):
            before = _before(node)
            if node.args and before and self.from_request(before, t.text_of(node.args[0])):
                return t.text_of(node.args[0])  # session.get("role")
            if before is None or self.kind(before) != "visitor" or self.target(node):
                return ""  # User.query.get(..) is the visitor
            return t.last_name(node) or w.last(node)  # user.is_admin()
        if isinstance(node, ast.Name | ast.Attribute) and self.known(node) == "visitor":
            return None if w.ALWAYS_THERE.search(self.full(node)) else ""
        return t.last_name(node)

    def called(self, test: ast.Call, truth: bool, forbids: bool, depth: int) -> Gate:
        """`if is_admin(user)`"""
        last, given = w.last(test), {self.kind(a) for a in _given(test)}
        if last == "bool" and test.args:
            return self.proves(test.args[0], truth, forbids, depth + 1)
        if not truth:
            return self.is_there(test, truth, forbids)
        if last in ("compare_digest", "verify_signature"):
            return CERTAIN
        asks = bool({"visitor", "mine", "token"} & given) and w.CHECK_NAME.search(last)
        if found := self.target(test):
            inside = self.inside(test, found)
            if inside.truthy == OPEN:
                return LOGIN if inside.kind == "visitor" else (UNSURE if asks else OPEN)
            return inside.truthy
        # any(r in user.roles for r in allowed), user.can("edit"), user.groups.filter(..).exists()
        about = test.args[0] if last in ("any", "all") and test.args else _before(test)
        if self.kind(about) in ("visitor", "mine") and any(map(w.ROLE.search, t.names(test))):
            return LOGIN if w.only_ordinary(test) else CERTAIN
        return UNSURE if asks else self.is_there(test, truth, forbids)

    def compared(self, test: ast.Compare, truth: bool, forbids: bool, depth: int) -> Gate:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        if isinstance(op, ast.Eq | ast.In | ast.Is):
            same = truth
        elif isinstance(op, ast.NotEq | ast.NotIn | ast.IsNot):
            same = not truth
        else:  # user.level < 3
            fields = [self.detail(n) or "" for n in (left, right) if self.kind(n) == "visitor"]
            return UNSURE if any(map(w.ROLE.search, fields)) else OPEN
        if isinstance(right, ast.Constant) and right.value in (None, False, True, ""):
            there = same if right.value is True else not same
            return self.proves(left, there, forbids, depth + 1)
        if w.SESSION.search(self.full(right)) and w.PERSON_KEY.search(t.text_of(left)):
            return w.about_visitor(t.text_of(left), same, forbids)  # "user_id" in session
        if not same:
            return OPEN
        kinds = [self.kind(left), self.kind(right)]
        if "visitor" not in kinds:
            sides = [
                self.tests.get(n.id, n) if isinstance(n, ast.Name) else n for n in (left, right)
            ]
            secret = any(map(w.is_secret, sides))
            return (
                CERTAIN if secret and all(w.TOKEN_WORD.search(w.words(n)) for n in sides) else OPEN
            )
        if kinds == ["visitor", "visitor"]:
            return OPEN
        who, other = (left, right) if kinds[0] == "visitor" else (right, left)
        return w.visitor_equals(self.detail(who) or "", other, self.kind(other))


def _before(call: ast.Call | None) -> ast.expr | None:
    """a.b in a.b.c(1)"""
    func = getattr(call, "func", None)
    return func.value if isinstance(func, ast.Attribute) else None


def _given(call: ast.Call) -> list[ast.expr]:
    return [*call.args, *(k.value for k in call.keywords)]


def _owners(call: ast.Call) -> list[ast.expr]:
    """The values of Order(user=me), but not of Order(approved_by=me)"""
    return [k.value for k in call.keywords if not w.DONE_BY.search(k.arg or "")]


def _chain(call: ast.Call) -> list[ast.Call]:
    """a(1).b(2).c(3) has three calls, the last one first."""
    links, node = [call], call.func
    while isinstance(node, ast.Attribute | ast.Subscript | ast.Call):
        if isinstance(node, ast.Call):
            links.append(node)
            if len(links) > _MAX_CHAIN:
                raise TooMuchCode
            node = node.func
        else:
            node = node.value
    return links
