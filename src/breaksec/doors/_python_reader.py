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

from breaksec.checks.python import _token
from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import DOUBTS_LOGIN, Does, Opens, Reason, Why
from breaksec.doors._python_app import Assignment, PythonApp, targets
from breaksec.doors._python_gate import (
    CERTAIN,
    LOGIN,
    OPEN,
    PERSONAL,
    Gate,
    because,
    both,
    either,
    for_accounts,
    needs_account,
    unsure,
    with_way_in,
)

_KINDS = ("visitor", "mine", "token", "row")  # the most telling first
_DEPTH = 5  # how many functions deep we follow calls
_MAX_STEPS = 3_000_000  # for the whole app, so that a hostile repo stays quick
_DOOR_STEPS = 60_000  # for one door, so that one strange function doesn't hide the others
_MAX_ACTS = 300  # different things that one function does, with the functions it calls
_MAX_CHAIN = 100  # a(1).b(2).c(3)... has this many parts at most
_REFUSALS = {"Exception", "BaseException", "HTTPException", "PermissionDenied", "Forbidden"}
_ADDRESS = re.compile(
    r"(^|\.)(request\.(path|path_info|full_path|url|endpoint|blueprint)|url_name)"
    r"(\.(path|lower|strip|rstrip))*$"
)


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
    url: str = ""  # only for hooks, which may have a list of open addresses
    endpoint: str = ""  # its name in Flask: "shop.start"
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
    always: bool = False  # it says True for this door, whoever is asking
    turns_away: bool | None = None  # the part that runs for this address. None: we don't know it
    given: bool = False  # it is told who is asking, so it doesn't find that out itself
    proof: Gate | None = None  # the answer of Reader.proof(), which is asked at every call
    forged: bool = False  # it reads a token without checking the signature


def _first(kinds: Iterable[str]) -> str:
    return min((k for k in kinds if k), key=_KINDS.index, default="")


class Reader:
    """Reads functions, and remembers what it has read."""

    def __init__(self, app: PythonApp) -> None:
        self.app = app
        self.steps = 0
        self.notes: list[str] = []  # what we could not check
        self.next_door()
        self._known: dict[tuple, Story] = {}
        # Both are asked at every call, and reading a long function each time takes minutes.
        self._turns_away: dict[int, bool] = {}
        self._asks_address: dict[int, bool] = {}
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
            self.give_up()

    def give_up(self) -> None:
        """The door becomes "not sure". The note says so too: we have not seen all it does."""
        self.notes.append("NOT CHECKED: some Python code is too much to follow to the end")
        raise TooMuchCode

    def read(
        self,
        path: str,
        function: t.Function,
        kinds: dict[str, str] | None = None,
        env: Env = Env(),
        watch: str = "",
        depth: int = 0,
        filled: str = "",
    ) -> Story:
        """`kinds`: what the parameters hold. `watch`: note what is proven where this is called.
        `filled`: the name of a list from outside that surely has something in it."""
        kinds = kinds or {}
        key = (id(function), tuple(sorted(kinds.items())), env, watch, filled)
        if key not in self._known:
            self._known[key] = Story()  # for functions that call each other in a circle
            try:
                reading = Reading(self, path, kinds, env, watch, depth, filled)
                self._known[key] = reading.run(function)
            except BaseException:
                del self._known[key]  # half a story would look like "no check"
                raise
        return self._known[key]

    def asks_address(self, function: t.Function) -> bool:
        """Could it look at the address, such as `request.path`?"""
        if id(function) not in self._asks_address:
            words = {"path", "url", "endpoint", "blueprint"}
            self._asks_address[id(function)] = bool(t.names(function) & words)
        return self._asks_address[id(function)]

    def refuses(self, path: str, nodes: Iterable[ast.AST], only_403: bool = False) -> bool:
        """Does this code send people away, also with `raise no_login()` from a helper?"""
        nodes = list(nodes)
        helpers = {}  # each once: 3,000 calls of a long function would copy it 3,000 times
        for node in [n for n in nodes if isinstance(n, ast.Raise | ast.Return | ast.Expr)]:
            call = node.exc if isinstance(node, ast.Raise) else node.value
            found = self.app.find(path, t.dotted(call)) if isinstance(call, ast.Call) else None
            if found and isinstance(found[1], t.Function):
                helpers[id(found[1])] = found[1]
        for helper in helpers.values():
            nodes += t.walk(helper)
        return w.refuses(nodes, only_403)

    def proof(self, path: str, function: t.Function, story: Story) -> Gate:
        if story.proof is None:
            story.proof = self._find_proof(path, function, story)
        return story.proof

    def _find_proof(self, path: str, function: t.Function, story: Story) -> Gate:
        """What is proven if this check lets somebody pass? It may have a way out that we can't
        explain, for guests or for development: then it is no open door, but we are not sure."""
        gate = story.passes
        if needs_account(gate) or gate.otherwise:
            return gate
        login = story.kind == "visitor" and not story.given or w.CURRENT_USER.search(function.name)
        second = self._way_in(path, function, story) if login else None
        if gate.opens is Opens.EVERYONE:
            away = story.turns_away
            if not (self._sends_away(path, function) if away is None else away):
                # `return AnonymousUser()` is an optional login, `return TEST_USER` a way in.
                values = [v for v, g in story.returns if v and g.opens is Opens.EVERYONE]
                nobody = any(w.NOBODY.search(w.words(v)) for v in values)
                return second if second and not nobody else gate
            ways_out = [value for value, g in story.returns if g.opens is Opens.EVERYONE]
            if story.kind and not any(map(w.is_something, ways_out)):
                return gate  # `if not token: return None`: here a login is optional
        if second:
            return second
        reason = Reason.LOGIN if login else Reason.CHECK
        if gate.opens is Opens.EVERYONE:
            return replace(unsure(reason, path, function, function.name), personal=gate.personal)
        if login and gate.why and gate.why[0].reason not in DOUBTS_LOGIN:
            gate = replace(gate, why=(replace(gate.why[0], reason=reason), *gate.why[1:]))
        return gate

    def _way_in(self, path: str, function: t.Function, story: Story) -> Gate | None:
        """`if guest is not None: return guest` in a login that asks all others for a token"""
        guests, others = [], []
        for value, gate in story.returns:
            # (None, "wrong password") and redirect("/login") are no visitors.
            answer = w.sends_away(value) or isinstance(value, ast.Tuple)
            sure = needs_account(gate) or gate.otherwise or not w.is_something(value) or answer
            (others if sure else guests).append((value, gate))
        if not guests or not any(needs_account(gate) for _, gate in others):
            return None
        line = guests[0][0].lineno
        why = Why(Reason.WAY_IN, path, line, function.name, len(guests) - 1)
        return with_way_in(either(gate for _, gate in others), why)

    def _sends_away(self, path: str, function: t.Function) -> bool:
        if id(function) not in self._turns_away:
            self._turns_away[id(function)] = self.refuses(path, t.walk(function))
        return self._turns_away[id(function)]


class Reading:
    """One function, read once."""

    def __init__(self, reader, path, kinds, env, watch="", depth=0, filled="") -> None:
        self.reader, self.app, self.path = reader, reader.app, path
        self.env, self.watch, self.depth, self.filled = env, watch, depth, filled
        self.scope: dict[str, str] = dict(kinds)  # what each variable holds
        self.tests: dict[str, ast.expr] = {}  # is_owner = a == b: what the variable stands for
        self.story = Story()
        self.noted: set[tuple] = set()  # the acts that are in the story already
        self.around = env.around  # the class that `self` belongs to
        self.written_in: ast.ClassDef | None = None
        self.cursors: dict[str, str] = {}  # cur.execute(..): whose rows does `cur` hold now?
        self.commits: list[Gate] = []
        self.ran: list[ast.stmt] = []  # the simple statements that may run for this door
        self.kinds: dict[int, str] = {}
        self.stores = False  # a changed object only matters if it is stored
        self.unsigned: set[int] = set()  # calls that read a token and don't check it

    def run(self, function: t.Function) -> Story:
        self.stores = bool(t.names(function) & {"commit", "save", "flush", "add", "merge"})
        self.written_in = self.app.class_of.get(id(function))
        tree = self.app.trees[self.path]
        self.unsigned = {id(c) for c in _token.unchecked_reads(function, tree)}
        self.around = self.around or self.written_in
        story = self.story
        story.given = "visitor" in self.scope.values()
        if end := self.block(function.body, OPEN):
            story.returns.append((None, end))
        story.passes = either(g for _, g in story.returns)
        story.truthy = either(
            both(g, self.proves(v, True))
            for v, g in story.returns
            if v and self.decide(v) is not False
        )
        # Nothing else gives an unsure answer without a reason: see either().
        place = Reason.ROLES, self.path, getattr(function, "lineno", 1), function.name
        story.passes = because(story.passes, *place)
        story.truthy = because(story.truthy, *place)
        stops = any(isinstance(node, ast.Raise) for node in self.ran)
        said = [v is not None and self.decide(v) is True for v, _ in story.returns]
        story.always = bool(said) and all(said) and not stops
        if self.env.url:
            story.turns_away = self.reader.refuses(self.path, _parts(self.ran))
        writes = any(a.does in (Does.CHANGES, Does.DELETES) for a in story.acts)
        # A helper that opens the database and commits (`yield cursor`) changes nothing itself.
        opens = any(isinstance(n, ast.Yield) for n in t.walk(function))
        if self.commits and not writes and not opens:
            mine = "mine" in self.scope.values()  # user.from_dict(data); db.session.commit()
            self.note(Act(Does.CHANGES, either(self.commits), mine))
        return story

    def note(self, act: Act) -> None:
        """Keep each different act once. A copy says nothing new, and functions that call each
        other again and again would otherwise pass on millions of copies."""
        others = act.gate.otherwise or OPEN
        # `==` doesn't compare these
        key = (act, act.gate.asked, act.gate.account, others.account)
        if key not in self.noted:
            if len(self.noted) >= _MAX_ACTS:
                self.reader.give_up()
            self.noted.add(key)
            self.story.acts.append(act)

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
        if not hasattr(node, "body"):
            self.ran.append(node)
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
            if any(_swallows(item.context_expr) for item in node.items):
                self.block(node.body, gate)  # the refusal is caught, so it proves nothing
                return gate
            return self.block(node.body, gate)
        if isinstance(node, ast.For | ast.AsyncFor | ast.While):
            gate = self.visit(node.test if isinstance(node, ast.While) else node.iter, gate)
            if not isinstance(node, ast.While):
                self.bind(node.target, node.iter, gate)
            self.block(node.body, gate)  # it may run zero times, so it proves nothing
            return self.block(node.orelse, gate)
        if isinstance(node, ast.Try):
            end = self.block([*node.body, *node.orelse], gate)
            # An error can come at any time, so nothing from the body is proven in a handler.
            ways = [end, *(self.block(h.body, gate) for h in node.handlers)]
            return self.block(node.finalbody, either(filter(None, ways))) if any(ways) else None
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
                forbids = self.reader.refuses(self.path, others, only_403=True)
                proof = self.proves(node.test, truth, forbids)
                if proof.opens is Opens.CERTAIN:
                    # "409, you already have a shop" is no question of who may do this.
                    conflict = any(getattr(n, "value", None) == 409 for n in others)
                    if conflict:
                        proof = replace(unsure(Reason.STATE, self.path, node), account=True)
                    else:
                        proof = replace(proof, asked=frozenset({id(node)}))
                ways.append(self.block(body, both(gate, proof)))
        if not any(ways):
            return None
        return because(either(filter(None, ways)), Reason.ROLES, self.path, node.lineno)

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
            sure = not self.handed_on(node.value, t.text_of(node.slice))
            if (
                sure
                and self.kind(node) == "visitor"
                and not w.ALWAYS_THERE.search(self.full(node.value))
            ):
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
                self.story.forged = self.story.forged or inside.forged
                for act in inside.acts:
                    self.reader.step()  # copying is work too
                    self.note(replace(act, gate=both(gate, act.gate)))
                proof = self.reader.proof(*found, inside)
                gate = both(gate, for_accounts(proof) if w.only_ordinary(link) else proof)
            elif id(link) in self.unsigned:
                self.story.forged = True  # anyone can write such a token
            elif w.CHECKS_SIGNATURE.search(t.dotted(link)):
                gate = both(gate, CERTAIN)
            elif w.CHECKS_TOKEN.search(t.dotted(link)):
                off = self.signature_off(link)
                if off is not False:  # then this call proves nothing
                    self.story.forged = True
                    if off is None:
                        gate = both(gate, unsure(Reason.UNCHECKED, self.path, link))
                    continue
                # A signed link to reset a password isn't a login.
                sent = not link.args or "token" in map(self.kind, _given(link))
                gate = both(gate, LOGIN if sent else unsure(Reason.LINK, self.path, link))
        self.act(node, links, gate)
        return gate

    def signature_off(self, call: ast.Call) -> bool | None:
        if not t.dotted(call).endswith("jwt.decode"):
            return False
        return _token.signature_off(call, self.app.trees[self.path])

    def target(self, call: ast.Call) -> tuple[str, t.Function] | None:
        """The function of this repo that is called."""
        if self.depth >= _DEPTH:
            return None
        if t.dotted(call).startswith("super.") and self.written_in:
            parents = self.app.parents(self.path, self.written_in)[1:]
            own = [(file, p) for file, p in parents if isinstance(p, ast.ClassDef)]
            return self.app.method(*own[0], w.last(call)) if own else None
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
        if not self.reader.asks_address(function):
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
            self.note(Act(Does.CHANGES, gate, held != "row"))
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
        if found := self.handed_on(source, word):
            return found
        name = self.full(source)
        if w.SESSION.search(name) and name.split(".")[0] not in self.scope:
            return "visitor" if w.PERSON_KEY.search(word) else ""
        sent = re.search(r"(^|\.)(cookies|headers)$", name)
        return "token" if sent and w.TOKEN_WORD.search(word) else ""

    def handed_on(self, source: ast.expr, word: str) -> str:
        """kwargs["user"] in a decorator: what the page gets as `user`. It can be None."""
        return self.scope.get(f"{t.dotted(source)}[{word}]", "")

    def call_kind(self, node: ast.Call) -> str:
        if id(node) in self.unsigned:
            return ""  # the caller wrote what is in it
        last, before = w.last(node), _before(node)
        if last in ("get", "pop") and before and node.args:
            if found := self.from_request(before, t.text_of(node.args[0])):
                return found
        if t.dotted(node) == "self.get_object" and not self.target(node):
            return self.known(node.func)
        if last == "getattr" and len(node.args) > 1:  # getattr(g, "user", None)
            return self.known(ast.Attribute(node.args[0], t.text_of(node.args[1]), ast.Load()))
        if found := self.target(node):
            inside = self.inside(node, found)
            named = w.CURRENT_USER.search(last) and not inside.forged
            return inside.kind or ("visitor" if named else "")
        full = self.full(node.func)
        given = [self.kind(k) for k in _given(node)]
        if w.CHECKS_SIGNATURE.search(full):
            return ""
        if w.CHECKS_TOKEN.search(full) and self.signature_off(node) is not False:
            return ""  # the caller wrote what is in it
        if w.CHECKS_TOKEN.search(full) or w.VISITOR.search(full):
            return "visitor" if not node.args or "token" in given else ""
        if w.CONVERSIONS.match(last):  # str(user.id), token.strip()
            return _first([*given, self.kind(before)])
        links = _chain(node)
        base = self.kind(_before(links[-1]))
        given = [self.kind(v) for link in links for v in _owners(link)]
        if last.startswith("fetch") and not any(given):
            return self.cursors.get(t.dotted(before), "row")
        if last.endswith(("Form", "Serializer")):  # OrderForm(instance=order) is that order
            return self.kind(t.keyword(node, "instance"))
        if last[:1].isupper():  # TokenData(**claims) still is the visitor, Order(user=me) is not
            if set(given) == {"visitor"} and len(given) == 1:
                return "visitor"
            return "mine" if {"visitor", "mine"} & set(given) else ""
        if "visitor" in given and self.finds_visitor(links):
            return "visitor"
        if "mine" in given and self.finds_person(links):
            return "visitor"
        if base == "visitor" and not _first(given):
            # user.to_dict() is the visitor, and user.orders.all() is not
            return "visitor" if self.known(before) == "visitor" else "mine"
        kind = _first([*given, base])
        # Session.objects.get(token=token) is the visitor
        kind = {"visitor": "mine", "token": "visitor"}.get(kind, kind)
        return kind or ("row" if any(map(w.reads, links)) else "")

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

    def finds_person(self, links: list[ast.Call]) -> bool:
        """db.query(User).filter(User.id == claims["sub"]).first(), or the same in SQL:
        db.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()"""
        for link in (x for x in links if len(x.args) == 2):
            sql = w.sql_text(link.args[0]).lower()
            only = w.SQL_ONE_ROW.fullmatch(sql.partition(" where ")[2])
            tables, values = w.SQL_TABLE.findall(sql), getattr(link.args[-1], "elts", [])
            if only and only[1] in w.ONE_PERSON and len(tables) == len(values) == 1:
                if w.PERSON_MODEL.search(tables[0]) and self.kind(values[0]) == "visitor":
                    return w.last(links[0]) == "fetchone"
        tests = [a for link in links for a in link.args if isinstance(a, ast.Compare)]
        if not tests or not w.ONE_RESULT.match(w.last(links[0])):
            return False
        return any(
            isinstance(test.left, ast.Attribute)
            and isinstance(test.ops[0], ast.Eq)
            and test.left.attr in w.ONE_PERSON
            and bool(w.PERSON_MODEL.search(t.last_name(test.left.value)))
            and self.kind(test.comparators[0]) == "visitor"
            for test in tests
        )

    # What does it do?

    def act(self, node: ast.Call, links: list[ast.Call], gate: Gate) -> None:
        if w.last(node) in ("commit", "flush"):
            self.commits.append(gate)
            return
        values = [v for link in links for v in _owners(link)]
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
        self.note(Act(max(found, key=list(Does).index), gate, personal, log))

    # What does a test prove?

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
            op, value = test.ops[0], self.door_value(test.left)
            texts = self.constants(test.comparators[0])
            if value and texts and not isinstance(op, ast.Lt | ast.LtE | ast.Gt | ast.GtE):
                same = self.matches(value, texts, whole=True)
                return None if same is None else same is isinstance(op, ast.Eq | ast.In | ast.Is)
        if isinstance(test, ast.Call) and w.last(test) == "startswith" and test.args:
            value, texts = self.door_value(_before(test)), self.constants(test.args[0])
            return self.matches(value, texts, whole=False) if value and texts else None
        if isinstance(test, ast.Call) and w.last(test) == "any" and test.args:
            loop = test.args[0]  # any(request.path.startswith(p) for p in OPEN)
            if isinstance(loop, ast.GeneratorExp) and len(loop.generators) == 1:
                part, inner = loop.generators[0], loop.elt
                if isinstance(inner, ast.Call) and inner.args and not part.ifs:
                    if t.dotted(inner.args[0]) == t.dotted(part.target):
                        return self.decide(ast.Call(inner.func, [part.iter], []))
        if isinstance(test, ast.Attribute) and self.door_value(test):
            return True  # if request.endpoint and ..
        form = t.dotted(test).endswith((".validate_on_submit", ".is_valid", "request.POST"))
        return False if form and self.env.method == "GET" else None

    def door_value(self, node: ast.AST | None) -> str:
        """What `request.path` is for this door, or "" if we don't know."""
        name = t.dotted(self.tests.get(t.dotted(node), node)) if node else ""
        if name.endswith("request.method"):
            return self.env.method
        if name in ("self.action", "view.action"):
            return self.env.action
        found = _ADDRESS.search(name)
        if not found or "endpoint" in found[2]:
            return self.env.endpoint if found else ""
        if "blueprint" in found[2]:
            return self.env.endpoint.rpartition(".")[0]
        return self.env.url if "path" in found[0] else ""

    def constants(self, node: ast.expr, depth: int = 0) -> list[str]:
        """["/login", "/signup"], also if it is written in another place. [] if we can't read it."""
        if isinstance(node, ast.Constant):
            return [str(node.value)]
        if isinstance(node, ast.Call) and w.last(node) in ("set", "frozenset", "tuple", "list"):
            return self.constants(node.args[0], depth) if node.args else []
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            found = [self.app.text(self.path, e) for e in node.elts]
            return [] if None in found else found
        name = t.dotted(node) if isinstance(node, ast.Name | ast.Attribute) else ""
        if self.app.library_name(self.path, name).endswith("SAFE_METHODS"):
            return ["GET", "HEAD", "OPTIONS"]
        there = (self.path, self.tests[name]) if name in self.tests else None
        there = there or (self.app.find(self.path, name) if name else None)
        if not there or depth > 3 or self.app.grows(there[0], name.split(".")[-1]):
            return []
        return self.constants(there[1], depth + 1)

    def matches(self, value: str, texts: list[str], whole: bool) -> bool | None:
        """Is this address in the list? /boats/<id> could be any number, so that may be unknown."""
        fixed = value.partition("<")[0]
        if value in texts or (not whole and fixed.startswith(tuple(texts))):
            return True
        return None if fixed != value and any(x.startswith(fixed) for x in texts) else False

    def proves(self, test: ast.expr, truth: bool, forbids: bool = False, depth: int = 0) -> Gate:
        """What do we know about the visitor if this test is true (or false)? `forbids`: the
        others get the answer "403, not allowed"."""
        gate = self.find_proof(test, truth, forbids, depth)
        return because(gate, Reason.PERMISSION, self.path, getattr(test, "lineno", 1))

    def find_proof(self, test: ast.expr, truth: bool, forbids: bool, depth: int) -> Gate:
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
        asked = [t.dotted(self.tests.get(name, test)) for name in t.names(test)]
        asked += [t.dotted(n) for n in ast.walk(test) if isinstance(n, ast.Attribute)]
        if any(map(_ADDRESS.search, asked)):
            # This may be a list of pages that are open, or closed.
            return unsure(Reason.ADDRESS, self.path, test)
        if isinstance(test, ast.Compare):
            return self.compared(test, truth, forbids, depth) if len(test.ops) == 1 else OPEN
        if isinstance(test, ast.Name) and test.id in self.tests:
            value = self.tests[test.id]
            if not isinstance(value, ast.Name | ast.Constant):
                found = self.proves(value, truth, forbids, depth + 1)
                if found != OPEN:
                    return found
        if isinstance(test, ast.Call) and truth:
            return self.called(test, forbids)
        return self.is_there(test, truth, forbids)

    def is_there(self, node: ast.expr, truth: bool, forbids: bool) -> Gate:
        """`if user`, `if user.is_admin`, `if session.get("role")`"""
        if forbids and (gate := self.nothing_missing(node, truth)):
            return gate
        kind = self.kind(node)
        if kind == "visitor":
            return w.about_visitor(self.detail(node), truth, forbids)
        if kind == "mine" and forbids and any(map(w.ROLE.search, t.names(node))):
            return unsure(Reason.PERMISSION, self.path, node)  # it may ask for no role at all
        return PERSONAL if kind == "mine" and truth else OPEN

    def nothing_missing(self, node: ast.expr, truth: bool) -> Gate | None:
        """missing = [p for p in permissions if not user.can(p)]: if that is empty, the visitor
        can do all of them. It only proves something if there is at least one permission."""
        if truth or not isinstance(node, ast.ListComp) or len(node.generators) != 1:
            return None
        loop = node.generators[0]
        name = t.dotted(loop.iter)
        if not self.filled or name != self.filled or name in self.tests or len(loop.ifs) != 1:
            return None
        gate = self.proves(loop.ifs[0], False, forbids=True)
        return gate if gate.opens in (Opens.ACCOUNT, Opens.CERTAIN) else None

    def detail(self, node: ast.expr) -> str | None:
        """Which detail of the visitor is this? "" for the visitor, and None for an object that is
        there without a login too, such as Django's request.user."""
        node = node.value if isinstance(node, ast.Await) else node
        if isinstance(node, ast.Subscript) and self.handed_on(node.value, t.text_of(node.slice)):
            return ""  # kwargs["user"]
        if isinstance(node, ast.Call):
            before = _before(node)
            if node.args and before and self.handed_on(before, t.text_of(node.args[0])):
                return ""  # kwargs.get("user")
            if node.args and before and self.from_request(before, t.text_of(node.args[0])):
                return t.text_of(node.args[0])  # session.get("role")
            if before is None or self.kind(before) != "visitor" or self.target(node):
                return ""  # User.query.get(..) is the visitor
            if not node.args and w.ONE_RESULT.match(w.last(node)):
                return ""  # db.query(Session).filter(Session.id == cookie).first()
            return t.last_name(node) or w.last(node)  # user.is_admin()
        if isinstance(node, ast.Name | ast.Attribute) and self.known(node) == "visitor":
            return None if w.ALWAYS_THERE.search(self.full(node)) else ""
        return t.last_name(node)

    def called(self, test: ast.Call, forbids: bool) -> Gate:
        """`if is_admin(user)`"""
        last = w.last(test)
        if t.dotted(test) == "bool" and len(test.args) == 1:
            return self.proves(test.args[0], True, forbids)
        about = test.args[0] if last in ("any", "all") and test.args else _before(test)
        if found := self.target(test):
            inside = self.inside(test, found)
            gate = LOGIN if inside.truthy == OPEN and inside.kind == "visitor" else inside.truthy
            gate = for_accounts(gate) if w.only_ordinary(test) else gate  # has_role(user, "buyer")
        elif last in ("compare_digest", "verify_signature"):
            return CERTAIN
        elif self.kind(about) in ("visitor", "mine") and any(map(w.ROLE.search, t.names(test))):
            # any(r in user.roles for r in allowed), user.groups.filter(name="staff").exists()
            return LOGIN if w.only_ordinary(test) else CERTAIN
        else:
            gate = self.is_there(test, True, forbids)
        asks = w.CHECK_NAME.search(last) and any(map(self.kind, _given(test)))
        if gate == OPEN and asks:
            place = found or (self.path, test)
            return unsure(Reason.CHECK, *place, last)
        return gate

    def compared(self, test: ast.Compare, truth: bool, forbids: bool, depth: int) -> Gate:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        if not isinstance(op, ast.Eq | ast.In | ast.Is | ast.NotEq | ast.NotIn | ast.IsNot):
            return OPEN  # user.points > 5
        same = truth is isinstance(op, ast.Eq | ast.In | ast.Is)
        if isinstance(right, ast.Constant) and right.value in (None, False, True, ""):
            return self.proves(left, same is (right.value is True), forbids, depth + 1)
        if w.SESSION.search(self.full(right)) and w.PERSON_KEY.search(t.text_of(left)):
            return w.about_visitor(t.text_of(left), same, forbids)  # "user_id" in session
        kinds = [self.kind(left), self.kind(right)]
        if not same or kinds == ["visitor", "visitor"]:
            return OPEN
        if "visitor" in kinds:
            who, other = (left, right) if kinds[0] == "visitor" else (right, left)
            if isinstance(op, ast.In | ast.NotIn) and other is right and self.one_group(right):
                return CERTAIN
            return w.visitor_equals(self.detail(who) or "", other, self.kind(other))
        sides = [self.tests.get(t.dotted(n), n) for n in (left, right)]
        tokens = all(w.is_token(w.words(n)) for n in sides)
        return CERTAIN if tokens and any(map(w.is_secret, sides)) else OPEN  # x_api_key == API_KEY

    def one_group(self, node: ast.expr) -> bool:
        """`user.id in team.members`, if the team was looked up: team = teams.get(team_id)"""
        if not w.is_group(node):
            return False
        found = self.tests.get(t.dotted(node.value), node.value)
        asked = found.args if isinstance(found, ast.Call) else []
        return isinstance(found, ast.Subscript) or any(
            not isinstance(a, ast.Constant) for a in asked
        )


def _parts(statements: list[ast.stmt]) -> list[ast.AST]:
    return [node for statement in statements for node in t.walk(statement)]


def _swallows(node: ast.expr) -> bool:
    """with suppress(Exception): an abort() inside doesn't stop anything"""
    if not isinstance(node, ast.Call) or w.last(node) != "suppress":
        return False
    return any(w.last(a) in _REFUSALS for a in node.args)


def _before(call: ast.Call | None) -> ast.expr | None:
    """a.b in a.b.c(1)"""
    func = getattr(call, "func", None)
    return func.value if isinstance(func, ast.Attribute) else None


def _given(call: ast.Call) -> list[ast.expr]:
    return [*call.args, *(k.value for k in call.keywords)]


def _owners(call: ast.Call) -> list[ast.expr]:
    """The values in Order(user=me), but not in Order(approved_by=me)"""
    named = [k.value for k in call.keywords if not w.DONE_BY.search(k.arg or "")]
    return [*call.args, *named]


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
