"""What must be true about the visitor before a piece of Python runs, and what does it do?

This walks through a function like Python does. At `if not user: abort(401)` it notes that
everything after it needs a login. At each change of the database it writes down what is known
about the visitor at that place. The code is only read, never run.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Opens
from breaksec.doors._python_app import PythonApp
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both, either

_DEPTH = 4  # how many functions deep we follow calls
_MAX_STEPS = 3_000_000  # for the whole app, so that a hostile repo stays quick
_MAX_CHAIN = 100  # a(1).b(2).c(3)... has this many parts at most
_DOOR_STEPS = 60_000  # for one door, so that one strange function doesn't hide the others


class TooMuchCode(Exception):
    pass


@dataclass(frozen=True)
class Act:
    """One thing that the code does with stored data."""

    does: Does
    gate: Gate
    personal: bool = False
    new: bool = False  # it adds a row, and leaves the others alone
    minor: bool = False  # a counter or a log next to the real work
    by_code: bool = False  # it changes a row that was found with a code, such as a coupon


@dataclass(frozen=True)
class Env:
    """The door through which the code is reached, for tests like `request.method == "POST"`."""

    method: str = ""
    url: str = ""
    endpoint: str = ""  # its name in Flask or Django
    action: str = ""  # Django REST framework: "list", "destroy"
    around: ast.ClassDef | None = None  # the class of the door itself, not of a parent class
    saves: bool = False  # super().form_valid(form) stores the form
    own_rows: bool = False  # self.get_object() only finds the visitor's own rows


@dataclass
class Story:
    returns: list[tuple[ast.expr | None, Gate]] = field(default_factory=list)
    acts: list[Act] = field(default_factory=list)
    reached: list[Gate] = field(default_factory=list)  # at each call of the watched name
    passes: Gate = OPEN  # proven if the function comes to an end, whatever it returns
    truthy: Gate = OPEN  # proven if it returns something else than None or False
    kind: str = ""  # what the result is, see _kind()


# What a variable holds, the most telling first:
#   visitor   the person who is asking, or their number
#   mine      something that was made or found with the visitor: "my orders"
#   token     a password or token that came with the request; it proves nothing until it is checked
#   found     a row that was found with a code from the address, such as an invitation
#   code      that code
#   coupon    a row that was found with a code that the visitor typed; that is no login
#   typed     that code
#   row       another row of the database
#   path, endpoint, method, action    parts of the request
_KINDS = ["visitor", "mine", "token", "found", "code", "coupon", "typed", "row"]


def _first(kinds: Iterable[str]) -> str:
    kinds = set(kinds)
    return next((k for k in _KINDS if k in kinds), "")


class Reader:
    """Reads functions, and remembers what it has read."""

    def __init__(self, app: PythonApp) -> None:
        self.app = app
        self.steps = 0
        self.door_steps = _DOOR_STEPS
        self._known: dict[tuple, Story] = {}
        self.made: dict[int, ast.Attribute] = {}  # see plain()
        self._address: dict[int, bool] = {}
        self.request_fields = self._request_fields()

    def _request_fields(self) -> set[str]:
        """`g.person`, if the function that sets it looks at the session or a token."""
        found = set()
        for tree in self.app.trees.values():
            for function in t.functions(tree):
                names = None
                for node in t.walk(function):
                    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
                        if t.dotted(node.value) in ("g", "request", "request.state"):
                            names = names or t.names(function)
                            known = w.PERSON_MODEL.search(node.attr) or w.PERSON_KEY.search(
                                node.attr
                            )
                            maybe = t.dotted(node.value) == "g" and names & w.SIGN_IN_DATA
                            if (known or maybe) and not w.NOT_A_PERSON.search(node.attr):
                                found.add(node.attr)
        return found

    def read(
        self,
        path: str,
        function: t.Function,
        kinds: dict[str, str] | None = None,
        env: Env = Env(),
        watch: str = "",
        depth: int = 0,
    ) -> Story:
        kinds = kinds or {}
        key = (id(function), tuple(sorted(kinds.items())), env, watch)
        if key not in self._known:
            self._known[key] = Story()  # for functions that call each other in a circle
            try:
                self._known[key] = _Reading(self, path, kinds, env, watch, depth).run(function)
            except BaseException:
                del self._known[key]  # half a story would look like "no check"
                raise
        return self._known[key]

    def asks_address(self, function: t.Function) -> bool:
        if id(function) not in self._address:
            names = {"path", "path_info", "endpoint", "blueprint", "url_name", "view_name"}
            self._address[id(function)] = bool(names & t.names(function))
        return self._address[id(function)]

    def reading(self, path: str, env: Env) -> _Reading:
        return _Reading(self, path, {}, env, "", 0)

    def step(self) -> None:
        self.steps += 1
        if self.steps > _MAX_STEPS or self.steps > self.door_steps:
            raise TooMuchCode

    def next_door(self) -> None:
        self.door_steps = self.steps + _DOOR_STEPS

    def named_like_a_check(self, name: str, function: t.Function, story: Story) -> bool:
        """It is called require_captain and can refuse people, but we don't see for what."""
        proven = {story.passes.opens, story.truthy.opens} - {Opens.EVERYONE}
        return not proven and bool(w.CHECK_NAME.search(name)) and w.refuses(t.walk(function))


class _Reading:
    """One function, read once."""

    def __init__(self, reader, path, kinds, env, watch, depth) -> None:
        self.reader, self.app, self.path = reader, reader.app, path
        self.env, self.watch, self.depth = env, watch, depth
        self.scope: dict[str, str] = dict(kinds)
        self.tests: dict[str, ast.expr] = {}  # is_owner = a == b: what the variable stands for
        self.story = Story()
        self.around: ast.ClassDef | None = None  # the class that `self` belongs to
        self.defined: ast.ClassDef | None = None  # the class in which this method is written
        self.queries: dict[str, str] = {}  # cur.execute(..): whose rows does `cur` hold now?
        self.commits: list[Gate] = []
        self.truthy: list[Gate] = []
        self.kinds: dict[int, str] = {}
        self.stores = False  # a changed object only matters if it is stored

    def run(self, function: t.Function) -> Story:
        self.stores = bool(t.names(function) & {"commit", "save", "flush", "add", "merge"})
        self.defined = self.app.class_of.get(id(function))
        self.around = self.env.around or self.defined
        end = self.block(function.body, OPEN)
        if end:
            self.story.returns.append((None, end))
        story = self.story
        story.passes = either(g for _, g in story.returns)
        story.truthy = either(self.truthy)
        writes = [a for a in story.acts if a.does in (Does.CHANGES, Does.DELETES)]
        # A helper that opens the database and commits (`yield cursor`) changes nothing itself.
        opens = any(isinstance(n, ast.Yield) for n in t.walk(function))
        if self.commits and not writes and not opens:  # user.from_dict(data); db.session.commit()
            story.acts.append(
                Act(Does.CHANGES, either(self.commits), either(self.commits).personal)
            )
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
            if node.value and self.decide(node.value) is not False:
                self.truthy.append(both(gate, self.proves(node.value, True)))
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
        if isinstance(node, ast.Try | ast.TryStar):
            return self.attempt(node, gate)
        if isinstance(node, ast.Match):
            gate = self.visit(node.subject, gate)
            ends = [self.block(case.body, gate) for case in node.cases]
            return either([gate, *(e for e in ends if e)])
        if isinstance(node, t.Function | ast.ClassDef):
            return gate
        if isinstance(node, ast.Assert):
            return both(self.visit(node.test, gate), self.proves(node.test, True))
        if isinstance(node, ast.Assign | ast.AnnAssign | ast.AugAssign):
            gate = self.visit(node.value, gate)
            for target in getattr(node, "targets", None) or [node.target]:
                self.bind(target, node.value, gate, isinstance(node, ast.AugAssign))
            return gate
        if isinstance(node, ast.Expr):
            gate = self.visit(node.value, gate)
            self.story.kind = _first(
                [
                    self.story.kind,
                    *(
                        self.kind(node.value.value)
                        for _ in [0]
                        if isinstance(node.value, ast.Yield)
                    ),
                ]
            )
            return None if w.ends_request(node.value) else gate
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                gate = self.visit(child, gate)
        return gate

    def branch(self, node: ast.If, gate: Gate) -> Gate | None:
        gate = self.visit(node.test, gate)
        known = self.decide(node.test)
        yes = no = None
        if known is not False:
            forbids = w.forbids(n for s in node.orelse for n in t.walk(s))
            yes = self.block(node.body, both(gate, self.proves(node.test, True, forbids)))
        if known is not True:
            forbids = w.forbids(n for s in node.body for n in t.walk(s))
            no = self.block(node.orelse, both(gate, self.proves(node.test, False, forbids)))
        ways = [g for g in (yes, no) if g]
        return either(ways) if ways else None

    def attempt(self, node: ast.Try, gate: Gate) -> Gate | None:
        end = self.block(node.body, gate)
        if end:
            end = self.block(node.orelse, end)
        # An error can come at any time, so nothing from the body is proven in a handler.
        ends = [self.block(h.body, gate) for h in node.handlers]
        ways = [g for g in (end, *ends) if g]
        after = either(ways) if ways else None
        last = self.block(node.finalbody, after or gate)
        return after and last and both(after, last)

    # Expressions

    def visit(self, node: ast.AST | None, gate: Gate) -> Gate:
        """Look at each call, in the order in which Python runs them."""
        if node is None or isinstance(node, ast.Lambda | ast.Constant):
            return gate
        self.reader.step()
        if isinstance(node, ast.IfExp):  # return view() if g.user else redirect("/login")
            gate = self.visit(node.test, gate)
            if self.decide(node.test) is not False:
                self.visit(node.body, both(gate, self.proves(node.test, True)))
            if self.decide(node.test) is not True:
                self.visit(node.orelse, both(gate, self.proves(node.test, False)))
            return gate
        if isinstance(node, ast.BoolOp):  # only the first part surely runs
            gate = self.visit(node.values[0], gate)
            for value in node.values[1:]:
                self.visit(value, gate)
            return gate
        if isinstance(node, ast.Call):
            return self.call(node, gate)
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            for part in node.generators:
                gate = self.visit(part.iter, gate)
                self.bind(part.target, part.iter, gate)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.visit(child, gate)
            return gate
        if isinstance(node, ast.NamedExpr):
            gate = self.visit(node.value, gate)
            self.bind(node.target, node.value, gate)
            return gate
        for child in ast.iter_child_nodes(node):
            gate = self.visit(child, gate)
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            # session["user_id"] stops with an error if nobody is logged in.
            if self.kind(node) == "visitor" and not w.has_no_login(self.full(node.value)):
                gate = both(gate, LOGIN)
        return gate

    def call(self, node: ast.Call, gate: Gate) -> Gate:
        """a(1).b(2).c(3) is read as one thing."""
        links = _chain(node)
        gate = self.visit(_receiver(links[-1]), gate)
        for link in reversed(links):
            for value in [*link.args, *(k.value for k in link.keywords)]:
                gate = self.visit(value, gate)
            name = t.dotted(link.func)
            given = any(isinstance(a, ast.Name) and a.id == self.watch for a in link.args)
            if self.watch and (name == self.watch or given):  # view(..), ensure_sync(view)(..)
                self.story.reached.append(gate)
            if inside := self.inside(link):
                for act in inside.acts:
                    self.story.acts.append(replace(act, gate=both(gate, act.gate)))
                gate = both(gate, inside.passes)
                found = self.target(link)
                if found and self.reader.named_like_a_check(found[1].name, found[1], inside):
                    gate = both(gate, UNSURE)
            elif proof := self.library_check(link):
                gate = both(gate, proof)
        self.act(node, links, gate)
        if self.kind(node) == "found" and w.FAILS_WITHOUT.search(t.dotted(node.func)):
            gate = both(gate, UNSURE)  # only people who have the invitation get further
        return gate

    def target(self, call: ast.Call) -> tuple[str, t.Function] | None:
        on_row = bool(self.kind(_receiver(call)))
        found = self.app.called(self.path, call, self.around, on_row)
        base = _receiver(call)
        if not found and self.defined and isinstance(base, ast.Call) and t.dotted(base) == "super":
            for file, parent in self.app.parents(self.path, self.defined)[1:]:
                if isinstance(parent, ast.ClassDef):
                    return self.app.method(file, parent, call.func.attr)
        return found

    def inside(self, call: ast.Call) -> Story | None:
        """What the called function of this repo does, with what it is given here."""
        if self.depth >= _DEPTH:
            return None
        found = self.target(call)
        if not found:
            return None
        path, function = found
        names = t.view_arguments(function)
        if names[:1] == ["cls"]:
            names = names[1:]
        given = [*zip(names, call.args, strict=False), *((k.arg, k.value) for k in call.keywords)]
        kinds = {name: kind for name, value in given if name and (kind := self.kind(value))}
        around = (
            self.around if t.dotted(call.func).startswith(("self.", "cls.", "super.")) else None
        )
        if isinstance(call.func, ast.Attribute) and (kind := self.kind(call.func.value)):
            kinds["self"] = kind  # current_user.follow(..) changes the visitor's own row
        env = replace(self.env, around=around)
        if env.url and not self.reader.asks_address(function):
            env = replace(env, url="", endpoint="")  # then it is read once for all doors
        return self.reader.read(path, function, kinds, env, "", self.depth + 1)

    def library_check(self, call: ast.Call) -> Gate | None:
        """Calls that stop with an error if the token or signature is wrong."""
        name = t.dotted(call.func)
        if w.CHECKS_SIGNATURE.search(name):
            return CERTAIN
        if w.CHECKS_TOKEN.search(name):
            kinds = {self.kind(a) for a in [*call.args, *(k.value for k in call.keywords)]}
            return UNSURE if kinds & {"code", "found", "typed", "coupon"} else LOGIN
        return None

    def bind(self, target: ast.expr, value: ast.expr, gate: Gate, counts: bool = False) -> None:
        """Remember what a variable holds."""
        kind = self.kind(value)
        self.kinds.clear()
        if isinstance(target, ast.Tuple | ast.List | ast.Starred):
            for part in getattr(target, "elts", None) or [target.value]:
                self.bind(part, value, gate, counts)
            return
        name = t.dotted(target)
        if isinstance(target, ast.Name):
            if not counts:
                self.scope[name] = kind or self.request_part(value)
                self.tests[name] = value
            return
        if not name or name.startswith(("session", "request.", "g.", "st.")):
            return
        if name.startswith("self.") and name.count(".") == 1:
            self.scope[name] = kind
            if (held := self.scope.get("self")) in ("row", "mine", "visitor") and "._" not in name:
                self.story.acts.append(Act(Does.CHANGES, gate, held != "row", minor=counts))
            return
        # tutor.approved = True: a change of the row that `tutor` holds
        root = target.value
        if isinstance(target, ast.Subscript) and self.kind(root) != "visitor":
            return  # a dict, or a table in memory
        while isinstance(root, ast.Attribute | ast.Subscript) and self.kind(root) != "row":
            root = root.value
        held = "" if re.search(r"(?i)(^|_)form$", t.dotted(root)) else self.kind(root)
        if held in ("row", "mine", "visitor", "found", "coupon"):
            if self.stores:
                personal = held in ("mine", "visitor")
                by_code = held in ("found", "coupon")
                self.story.acts.append(Act(Does.CHANGES, gate, personal, False, counts, by_code))
        elif kind in ("visitor", "mine") and not w.DONE_BY.search(name):
            self.scope[t.dotted(root)] = "mine"  # item.author = request.user
        if held == "row" and kind in ("visitor", "mine") and not w.DONE_BY.search(name):
            self.scope[t.dotted(root)] = "mine"
        self.kinds.clear()

    # Who is that?

    def full(self, node: ast.AST) -> str:
        """The full name if it comes from a library: "flask_login.current_user"."""
        name = t.dotted(node)
        if not name or name.split(".")[0] in self.scope:
            return name
        return self.app.library_name(self.path, name) or name

    def kind(self, node: ast.AST | None) -> str:
        """What this value is, see _KINDS."""
        node = self.plain(node)
        if id(node) not in self.kinds:  # remembered until a variable changes
            self.kinds[id(node)] = self.find_kind(node)
        return self.kinds[id(node)]

    def plain(self, node: ast.AST | None) -> ast.AST | None:
        """getattr(request, "user", None) is request.user"""
        if not isinstance(node, ast.Call) or t.dotted(node.func) != "getattr" or len(node.args) < 2:
            return node
        if id(node) not in self.reader.made and (name := t.text_of(node.args[1])):
            self.reader.made[id(node)] = ast.Attribute(node.args[0], name, ast.Load())
        return self.reader.made.get(id(node), node)

    def find_kind(self, node: ast.AST | None) -> str:
        self.reader.step()
        if isinstance(
            node, ast.Await | ast.Starred | ast.NamedExpr | ast.FormattedValue | ast.Yield
        ):
            return self.kind(node.value)
        if node is None or isinstance(node, ast.Constant | ast.Lambda):
            return ""
        if isinstance(node, ast.Name):
            return self.known(node)
        if isinstance(node, ast.Attribute):
            if node.attr == "lastrowid":
                return self.queries.get(t.dotted(node.value), "")
            found = self.known(node) or self.from_request(node.value, ast.Constant(node.attr))
            return found or self.kind(node.value) or ("typed" if w.COUPON.match(node.attr) else "")
        if isinstance(node, ast.Subscript):
            return self.from_request(node.value, node.slice) or self.kind(node.value)
        if isinstance(node, ast.Call):
            return self.call_kind(node)
        parts = [n for n in ast.iter_child_nodes(node) if isinstance(n, ast.expr)]
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            parts += [g.iter for g in node.generators]
        found = _first(map(self.kind, parts))
        if found == "visitor" and not isinstance(node, ast.BoolOp | ast.IfExp):
            return "mine"  # {"owner": user.id}
        return found

    def known(self, node: ast.Name | ast.Attribute) -> str:
        """A variable, or a name that always means the visitor, such as request.user."""
        name = t.dotted(node)
        if name in self.scope:
            kind = self.scope[name]
            return kind if kind in _KINDS else ""
        if name.startswith(("self.get_object", "self.object", "self.get_queryset")):
            return "mine" if self.env.own_rows else "row"
        if name.split(".")[0] in self.scope and name.split(".")[0] != "request":
            return ""
        full = self.full(node)
        if w.VISITOR.search(full):
            return "visitor"
        first, _, last = full.removeprefix("flask.").removeprefix("self.").rpartition(".")
        if first in ("g", "request", "request.state") and last in self.reader.request_fields:
            return "visitor"
        if w.TOKEN_SOURCE.search(full):
            return "token"
        return ""

    def from_request(self, source: ast.expr, key: ast.AST) -> str:
        """session["user_id"] is the visitor, request.headers["Authorization"] a token."""
        name, word = self.full(source), t.text_of(key)
        if w.SESSION.search(name) and name.split(".")[0] not in self.scope:
            return "visitor" if w.PERSON_KEY.search(word) else ""
        if re.search(r"(^|\.)(cookies|headers)$", name) and w.TOKEN_WORD.search(word):
            return "token"
        if re.search(r"request\.(form|json|data|POST|values|get_json)$", name) and w.COUPON.match(
            word
        ):
            return "typed"
        return ""

    def call_kind(self, node: ast.Call) -> str:
        last = t.dotted(node.func).split(".")[-1]
        if isinstance(node.func, ast.Attribute) and last in ("get", "pop") and node.args:
            if found := self.from_request(node.func.value, node.args[0]):
                return found
        if inside := self.inside(node):
            if inside.kind or not w.CURRENT_USER.search(last):
                return inside.kind
            return "visitor"
        full = self.full(node.func)
        if w.CHECKS_SIGNATURE.search(full):
            return ""
        if w.VISITOR.search(full) or w.GIVES_VISITOR.search(full):
            # A signed link to reset a password isn't a login.
            sent = {self.kind(a) for a in [*node.args, *(k.value for k in node.keywords)]}
            return "found" if sent & {"code", "found", "typed", "coupon"} else "visitor"
        given, links = [], _chain(node)
        for link in links:
            given += [self.kind(a) for a in link.args]
            given += [
                self.kind(k.value) for k in link.keywords if not w.DONE_BY.search(k.arg or "")
            ]
        base = self.kind(_receiver(links[-1]))
        if last in w.CONVERSIONS:  # str(user.id), token.strip()
            return _first([*map(self.kind, node.args), self.kind(_receiver(node))])
        if last in ("fetchone", "fetchall", "fetchmany") and not given:
            return self.queries.get(t.dotted(_receiver(links[-1])), "row")
        if "visitor" in given and (self.finds_visitor(links) or _makes(node, given)):
            return "visitor"
        if base == "visitor" and not _first(given):
            deep = t.dotted(node.func).count(".") - t.dotted(self.visitor_part(node)).count(".")
            return "visitor" if deep <= 1 else "mine"  # user.to_dict(), user.orders.all()
        kind = _first([*given, base])
        if kind == "row" and base != "row" and last[:1].isupper():
            # OrderForm(initial={"price": item.price}) is new, OrderForm(instance=item) is that row
            kept = [k.value for k in node.keywords if k.arg == "instance"]
            kept += node.args[:1] if last.endswith("Serializer") else []
            return _first(map(self.kind, kept))
        if kind == "visitor":
            return "mine"
        if kind == "token":  # serializer.loads(token), Session.objects.get(token=token)
            return "visitor"
        if last in ("text_input", "chat_input"):  # Streamlit: a code or password for this page
            asked = " ".join(t.text_of(a) for a in [*node.args, *(k.value for k in node.keywords)])
            return "code" if w.CODE_WORD.search(asked) or "password" in asked else ""
        if kind in ("code", "typed"):
            return "found" if kind == "code" else "coupon"
        return kind or ("row" if any(map(w.reads, links)) else "")

    def visitor_part(self, node: ast.AST) -> ast.AST:
        """request.user in request.user.orders.all()"""
        while isinstance(node, ast.Call | ast.Attribute | ast.Subscript):
            if isinstance(node, ast.Attribute) and self.known(node) == "visitor":
                return node
            node = node.func if isinstance(node, ast.Call) else node.value
        return node

    def finds_visitor(self, links: list[ast.Call]) -> bool:
        """User.query.get(session["user_id"]) is the visitor. Orders with that user are not."""
        if t.dotted(links[0]).split(".")[-1] in ("all", "filter", "filter_by", "paginate"):
            return False
        keys, others, models = set(), False, set()
        for link in links:
            last = t.dotted(link.func).split(".")[-1]
            pairs = [(k.arg or "", k.value) for k in link.keywords]
            texts = [t.text_of(a) for a in link.args]
            sql = next((s for s in map(w.sql_text, link.args) if w.SQL.match(s)), "")
            if sql:
                columns = w.SQL_WHERE.findall(sql.lower().partition(" where ")[2])
                others = others or len(columns) != 1
                keys |= set(columns)
                models |= set(w.SQL_TABLE.findall(sql))
            elif last == "eq" and len(link.args) == 2:
                pairs.append((texts[0], link.args[1]))
            elif last in ("get", "document", "get_or_404", "find_by_id") and link.args:
                pairs.append(("id", link.args[-1]))
            elif last in ("table", "from_", "collection"):
                models |= set(texts)
            for value in link.args:
                models |= {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
                for part in ast.walk(value):
                    if isinstance(part, ast.Compare) and isinstance(part.ops[0], ast.Eq):
                        pairs.append((t.last_name(part.left), part.comparators[0]))
                    elif isinstance(part, ast.Dict):
                        pairs += zip(map(t.text_of, part.keys), part.values, strict=True)
            for key, value in pairs:
                if self.kind(value) == "visitor":
                    keys.add(key)
        models |= set(t.dotted(links[0].func).split("."))
        if keys & {"id", "pk", "_id", "uid"}:
            return not others
        return any(map(w.PERSON_MODEL.search, models)) and bool(keys & w.PERSON_FIELDS)

    # What does it do?

    def act(self, node: ast.Call, links: list[ast.Call], gate: Gate) -> None:
        last = t.dotted(node.func).split(".")[-1]
        if last in ("commit", "flush"):
            self.commits.append(gate)
            return
        base = self.kind(_receiver(links[-1]))
        kinds = [base]
        if t.dotted(node) == "self.delete" and self.env.own_rows:  # Django's DeleteView
            kinds.append("mine")
        for link in links:
            kinds += [self.kind(a) for a in link.args]
            kinds += [
                self.kind(k.value) for k in link.keywords if not w.DONE_BY.search(k.arg or "")
            ]
        sql = next((s for link in links for s in map(w.sql_text, link.args) if w.SQL.match(s)), "")
        personal = bool({"visitor", "mine"} & set(kinds))
        if sql and w.SQL_DONE_BY.search(sql):
            personal = False
        if "execute" in last:
            self.queries[t.dotted(_receiver(node))] = "mine" if personal else "row"
        done = {
            "super.form_valid": Does.CHANGES,
            "super.perform_create": Does.CHANGES,
            "super.perform_update": Does.CHANGES,
            "super.perform_destroy": Does.DELETES,
        }
        if self.env.saves and (ready := done.get(t.dotted(node))):
            self.story.acts.append(Act(ready, gate, personal, new=self.env.action == "create"))
            return
        found = [does for link in links if (does := w.does(link, self.kind(_receiver(link)), sql))]
        if not found or (found == [Does.READS] and self.kind(node) == "visitor"):
            return  # to look up the visitor is part of the login
        worst = max(found, key=list(Does).index)
        words = f"{t.dotted(node)} {sql} {' '.join(n for a in node.args for n in t.names(a))}"
        text = sql.lower()
        self.story.acts.append(
            Act(
                worst,
                gate,
                personal or (worst is not Does.DELETES and gate.personal),
                new=worst is Does.CHANGES and w.adds(links, kinds, text),
                by_code=bool({"found", "coupon", "code", "typed"} & set(kinds)),
                minor=bool(w.LOGS.search(words) or w.COUNTER.search(text) or w.counts(links)),
            )
        )

    # What does a test prove?

    def request_part(self, node: ast.AST | None) -> str:
        """Is this value the address, the method or the name of the door?"""
        if isinstance(node, ast.Name) and self.scope.get(node.id) in w.PARTS:
            return self.scope[node.id]
        name = t.dotted(node) if node else ""
        return next((part for part, found in w.PARTS.items() if found.search(name)), "")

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
            left, op, right = test.left, test.ops[0], test.comparators[0]
            if isinstance(left, ast.Constant) and isinstance(op, ast.Eq | ast.NotEq):
                left, right = right, left
            value = self.door_value(left)
            wanted = self.constants(right)
            if value is None or wanted is None:
                return None
            if isinstance(op, ast.Eq | ast.In):
                return value in wanted
            return value not in wanted if isinstance(op, ast.NotEq | ast.NotIn) else None
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            if test.func.attr == "startswith" and test.args:
                return self.starts_with(test)
            if test.func.attr in ("validate_on_submit", "is_valid", "is_submitted"):
                return False if self.env.method in ("GET", "HEAD") else None
        if t.dotted(test) in ("request.POST", "self.request.POST", "request.FILES"):
            return False if self.env.method == "GET" else None
        if self.request_part(test) == "endpoint" and self.env.endpoint:
            return True
        return None

    def door_value(self, node: ast.expr) -> str | None:
        """What `request.method` or `request.path` is for this door, if we know it."""
        part = self.request_part(node)
        if part == "blueprint":
            return self.env.endpoint.rpartition(".")[0] or None
        value = getattr(self.env, part) if part else ""
        return value if value and "<" not in value else None

    def constants(self, node: ast.expr | None, depth: int = 0) -> list[str] | None:
        """["/login", "/signup"], also if it is written in another place."""
        if isinstance(node, ast.Constant):
            return [str(node.value)]
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            found = [self.app.text(self.path, e) for e in node.elts]
            return None if None in found else found
        if isinstance(node, ast.BinOp | ast.JoinedStr):
            text = self.app.text(self.path, node)
            return None if text is None else [text]
        name = t.dotted(node) if isinstance(node, ast.Name | ast.Attribute) else ""
        if name.endswith("SAFE_METHODS"):
            return ["GET", "HEAD", "OPTIONS"]
        if isinstance(node, ast.Call) and t.dotted(node) in ("set", "frozenset", "tuple", "list"):
            return self.constants(node.args[0], depth + 1) if node.args and depth < 3 else None
        if not name or depth > 2:
            return None
        if name in self.tests:
            return self.constants(self.tests[name], depth + 1)
        if name.startswith("self.") and self.around:
            there = self.app.attribute(self.path, self.around, name[5:])
        else:
            there = self.app.find(self.path, name)
        return self.constants(there[1], depth + 1) if there else None

    def starts_with(self, test: ast.Call) -> bool | None:
        part = self.request_part(test.func.value)
        starts = self.constants(test.args[0])
        if part not in ("url", "endpoint") or starts is None:
            return None
        value = getattr(self.env, part)
        if not value:
            return None
        fixed = value.partition("<")[0]
        if any(fixed.startswith(s) for s in starts):
            return True
        if fixed != value and any(s.startswith(fixed) for s in starts):
            return None
        return False

    def proves(self, test: ast.expr, truth: bool, forbids: bool = False, depth: int = 0) -> Gate:
        """What do we know about the visitor if this test is true (or false)?"""
        test = self.plain(test)
        self.reader.step()
        if depth > 12:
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
        if self.decide(test) is not None:
            return OPEN
        if any(
            self.request_part(n) in ("url", "endpoint", "blueprint")
            for n in ast.walk(test)
            if isinstance(n, ast.Name | ast.Attribute)
        ):
            return UNSURE  # this may be a list of pages that are open, or closed
        if isinstance(test, ast.Compare):
            return self.compared(test, truth, forbids, depth) if len(test.ops) == 1 else OPEN
        if isinstance(test, ast.Name) and test.id in self.tests:
            value = self.tests[test.id]
            if isinstance(value, ast.BoolOp | ast.Compare | ast.UnaryOp | ast.Call | ast.Await):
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
            return w.about_visitor(self.field(node), truth, forbids)
        if kind == "mine":
            return Gate(Opens.ACCOUNT if truth else Opens.EVERYONE, True)
        return UNSURE if kind == "found" and truth else OPEN

    def field(self, node: ast.expr) -> str | None:
        """Which detail of the visitor is this? "" for the visitor, and None for an object that is
        there without a login too, such as Django's request.user."""
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Name | ast.Attribute) and w.VISITOR.search(self.full(node)):
            return None if w.has_no_login(self.full(node)) else ""
        if isinstance(node, ast.Call):
            base = _receiver(node)
            if node.args and base is not None and self.from_request(base, node.args[0]):
                return t.text_of(node.args[0])  # session.get("role")
            if self.kind(base) != "visitor" or self.inside(node):
                return ""  # User.query.get(..) is the visitor
            return t.last_name(node) or t.dotted(node.func).split(".")[-1]  # user.is_admin()
        if isinstance(node, ast.Name):
            return ""
        if isinstance(node, ast.Attribute) and self.known(node) == "visitor":
            return ""  # g.person
        return t.last_name(node)

    def called(self, test: ast.Call, truth: bool, forbids: bool, depth: int) -> Gate:
        name = t.dotted(test.func)
        last = name.split(".")[-1]
        if name in ("bool", "any", "all") and test.args:
            if name == "bool":
                return self.proves(test.args[0], truth, forbids, depth + 1)
            if self.kind(test.args[0]) in ("visitor", "mine") and truth:
                roles = any(map(w.ROLE.search, t.names(test.args[0])))
                return CERTAIN if roles else UNSURE
            return OPEN
        if last in ("compare_digest", "verify_signature") and truth:
            return CERTAIN
        if inside := self.inside(test):
            if not truth:
                return OPEN
            found = self.target(test)
            if found and self.reader.named_like_a_check(last, found[1], inside):
                return UNSURE
            if inside.truthy == OPEN and inside.kind == "visitor":
                return LOGIN
            return inside.truthy
        if self.kind(test) in ("visitor", "mine") and isinstance(test.func, ast.Attribute):
            if w.ROLE.search(last) or re.search(r"(^|\.)groups\.", name):
                texts = {t.text_of(a).lower() for a in ast.walk(test)} - {""}
                if not truth:
                    return OPEN
                return LOGIN if texts and texts <= w.ORDINARY_ROLES else CERTAIN
        return self.is_there(test, truth, forbids)

    def compared(self, test: ast.Compare, truth: bool, forbids: bool, depth: int) -> Gate:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        if isinstance(op, ast.Eq | ast.In | ast.Is):
            same = truth
        elif isinstance(op, ast.NotEq | ast.NotIn | ast.IsNot):
            same = not truth
        else:  # user.level < 3
            fields = [self.field(n) or "" for n in (left, right) if self.kind(n) == "visitor"]
            return UNSURE if any(map(w.ROLE.search, fields)) else OPEN
        if isinstance(right, ast.Constant) and right.value in (None, False, True, ""):
            there = same if right.value is True else not same
            return self.proves(left, there, forbids, depth + 1)
        if isinstance(op, ast.In | ast.NotIn) and t.text_of(left):
            if w.SESSION.search(self.full(right)) and w.PERSON_KEY.search(t.text_of(left)):
                return w.about_visitor(t.text_of(left), same, forbids)  # "user_id" in session
        if not same:
            return OPEN
        kinds = [self.kind(left), self.kind(right)]
        if "visitor" not in kinds:
            sides = (left, right) if w.is_secret(left) else (right, left)
            known = [self.tests.get(n.id, n) if isinstance(n, ast.Name) else n for n in sides]
            checks = any(map(w.is_secret, known))
            return CERTAIN if checks and w.TOKEN_WORD.search(w.words(sides[1])) else OPEN
        who, other = (left, right) if kinds[0] == "visitor" else (right, left)
        if kinds == ["visitor", "visitor"]:
            return OPEN
        return w.visitor_equals(self.field(who) or "", other, self.kind(other))


def _receiver(call: ast.Call) -> ast.expr | None:
    """a.b in a.b.c(1)"""
    return call.func.value if isinstance(call.func, ast.Attribute) else None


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


def _makes(call: ast.Call, given: list[str]) -> bool:
    """TokenData(**claims) still is the visitor."""
    name = t.dotted(call.func).split(".")[-1]
    if name.endswith(("Form", "Serializer")):
        return False
    return name[:1].isupper() and set(given) == {"visitor"}
