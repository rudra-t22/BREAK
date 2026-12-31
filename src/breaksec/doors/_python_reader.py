"""What must be true about the visitor before a piece of Python runs, and what does it do?

This walks through a function like Python does. At `if not user: abort(401)` it notes that
everything after it needs a login. At each change of the database it writes down what is known
about the visitor at that place. The code is only read, never run.

`kind()` says what a value is:
  visitor   the person who is asking, or their number
  member    one row that was found with who the visitor is: their place in a team
  mine      something that was made or found with the visitor: "my orders"
  token     a password or token that came with the request; it proves nothing until it is checked
  row       another row of the database
"""

from __future__ import annotations

import ast
import re
from collections import ChainMap
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from breaksec.checks.python import _token
from breaksec.checks.python import _tree as t
from breaksec.doors import _python_rows as rows
from breaksec.doors import _python_words as w
from breaksec.doors._door import DOUBTS_LOGIN, Does, Opens, Reason, Why
from breaksec.doors._python_app import Assignment, PythonApp, targets
from breaksec.doors._python_classes import Class, Classes
from breaksec.doors._python_gate import (
    CERTAIN,
    LOGIN,
    OPEN,
    PERSONAL,
    Gate,
    Setting,
    because,
    both,
    either,
    for_accounts,
    is_open,
    needs_account,
    unsure,
    with_way_in,
)
from breaksec.doors._python_ties import NOTHING, Sources, Ties
from breaksec.doors._python_values import (
    Value,
    first_kind,
    join,
    mixed_kind,
    unknown,
    way_in,
)

OWN = ("visitor", "member", "mine")
_DEPTH = 8  # how many functions deep we follow calls
_MAX_STEPS = 3_000_000  # for the whole app, so that a hostile repo stays quick
_DOOR_STEPS = 60_000  # for one door, so that one strange function doesn't hide the others
_MAX_ACTS = 300  # different things that one function does, with the functions it calls
_MAX_CHAIN = 100  # a(1).b(2).c(3)... has this many parts at most
# The things that live as long as one request: g.user, request.state.claims, scope["user"]
_BAG = re.compile(
    r"^((flask\.|quart\.)?g|(self\.)?(\w{0,20}request|req|websocket|ws|conn|connection|context|ctx)"
    r"(\.state|\.scope|\.environ)?|scope)$"
)
_SETTING = re.compile(r"(?i)(^|[._])(settings?|config|conf|cfg|environ|getenv|env|secrets)([._]|$)")
_CONSTANT = re.compile(r"^(\w+\.)*[A-Z][A-Z0-9_]+$")
_PLAIN_FUNCTIONS = {"bool", "str", "int", "len", "getattr", "strtobool"}
_PUBLIC = re.compile(r"(?i)^(is_)?(public|published|unlisted|shared)(_at)?$|visibility")
_HIGH = re.compile(r"(?i)admin|owner|staff|manager|moderator|editor")
_SIGN_IN_VIEW = re.compile(r"(?i)^(log|sign)_?(in|up|out)|^regist|callback$")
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
    sources: Sources = NOTHING  # what the caller sent to say which thing: see _python_ties.py
    looks_up: bool = False  # it only finds the member that a check asks for


@dataclass(frozen=True)
class Env:
    """The door through which the code is reached, for tests like `request.method == "POST"`."""

    method: str = ""
    url: str = ""  # only for hooks, which may have a list of open addresses
    endpoint: str = ""  # its name in Flask: "shop.start"
    action: str = ""  # Django REST framework: "list", "destroy"
    around: ast.ClassDef | None = None  # the class of the door itself, not of a parent class
    login: bool = False  # this code finds out who the visitor is, so a right password is a login


class Answer(NamedTuple):
    """Somebody that a login finds"""

    node: ast.expr
    gate: Gate  # what is proven about them
    made_up: bool  # the code doesn't look at the caller to find them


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
    nothing: bool = False  # it surely answers None or False for this door
    hollow: bool = False  # it may answer {} or False, which isn't None
    parts: list[Value] | None = None  # `return user, None`: what each of them is
    fields: dict[str, list[Value]] = field(default_factory=dict)  # g.user = ..
    full: list[Answer] = field(default_factory=list)  # each answer that is somebody
    origin: Sources = NOTHING  # what the caller sent to get this answer
    handed: set[Sources] = field(default_factory=set)  # and what goes to code that we can't read
    logs_in: list[Answer] = field(default_factory=list)  # login_user(diver), request.user = diver


class Reader:
    """Reads functions, and remembers what it has read."""

    def __init__(self, app: PythonApp) -> None:
        self.app = app
        self.steps = 0
        self.notes: list[str] = []  # what we could not check
        self.next_door()
        self.login = LOGIN  # what a login of a library proves in this app: see _python_logins.py
        self._known: dict[tuple, Story] = {}
        self._matches: dict[int, list[ast.stmt]] = {}
        # Both are asked at every call, and reading a long function each time takes minutes.
        self._turns_away: dict[int, bool] = {}
        self._asks_address: dict[int, bool] = {}
        self.classes = Classes(app)
        self.has_groups = rows.has_groups(app)
        # (id of a function, name of a parameter): the sources of what Depends(..) gives it
        self.given_by: dict[tuple[int, str], Sources] = {}
        # What the parameters of a FastAPI function hold. Routes fills this in.
        self.parameters: Callable = lambda path, function: ({}, {}, OPEN)
        # `g.person`: the functions that set it, and later what it is
        self._setters: dict[str, list[tuple[str, t.Function]]] = {}
        self._fields: dict[str, Value | None] = {}
        for path, tree in app.trees.items():
            for function in t.functions(tree):
                if t.routes(function) or _SIGN_IN_VIEW.search(function.name):
                    continue  # that is only there for this one page
                for node in t.walk(function):
                    name = field_name(node, ast.Store)
                    if isinstance(node, ast.Call) and w.last(node) == "set":
                        name = self.context_variable(path, node)
                    if name and not w.NOT_A_PERSON.search(name):
                        self._setters.setdefault(name, []).append((path, function))

    def context_variable(self, path: str, call: ast.Call) -> str:
        """sailor = ContextVar("sailor"): also lives as long as one request. sailor.set(x) and
        sailor.get() give its place and name, any other call ""."""
        if w.last(call) not in ("set", "get") or not isinstance(call.func, ast.Attribute):
            return ""
        if len(call.args) != (w.last(call) == "set") or not isinstance(call.func.value, ast.Name):
            return ""
        file, name = self.app.trace(path, call.func.value.id)
        value = self.app.values.get(file, {}).get(name)
        return f"{file}:{name}" if w.last(value) == "ContextVar" else ""

    def field(self, name: str) -> Value | None:
        """What `g.person` holds, or None if nothing in the app sets it for all pages"""
        if name not in self._fields:
            self._fields[name] = None  # for functions that read what they set
            found, looks = [], False
            try:
                for path, function in dict.fromkeys(self._setters.get(name, [])[:20]):
                    kinds, doubts, gate = self.parameters(path, function)
                    story = self.read(path, function, kinds, doubts=doubts)
                    looks = looks or bool(t.names(function) & w.SIGN_IN_DATA)
                    for value in story.fields.get(name, []):
                        yes = value.yes and both(gate, value.yes)
                        value = replace(value, yes=yes, kind="" if story.forged else value.kind)
                        found.append((value, path, function))
            except BaseException:
                del self._fields[name]
                raise
            self._fields[name] = self._one_field(found, looks)
        return self._fields[name]

    def _one_field(self, found: list[tuple[Value, str, t.Function]], looks: bool) -> Value | None:
        full = [x for x in found if x[0].yes is not None]
        if not full:
            return None
        value, path, function = full[0]
        value = join([v for v, _, _ in found], (path, function.name))
        if value.kind in ("visitor", "member", "token") or not looks:
            return value if value.kind else None
        if value.yes.opens is Opens.EVERYONE:
            # It comes from a header or a cookie, but who says that this is right?
            line = getattr(value.node, "lineno", function.lineno)
            why = Why(Reason.LOGIN, path, line, function.name)
            return replace(value, kind="visitor", yes=Gate(Opens.UNSURE, why=(why,)))
        return replace(value, kind="visitor", yes=replace(value.yes, personal=False))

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
        filled: frozenset[str] = frozenset(),
        doubts: dict[str, Gate] | None = None,
        given: tuple = (),
    ) -> Story:
        """`kinds`: what the parameters hold. `watch`: note what is proven where this is called.
        `filled`: the names of lists from outside that surely have something in them.
        `doubts`: parameters that may hold a guest, or somebody whose token nobody checked.
        `given`: the sources of the parameters, see _python_ties.py"""
        kinds, doubts = kinds or {}, doubts or {}
        unsure_of = tuple((n, g, g.why, g.account) for n, g in sorted(doubts.items(), key=_name))
        login = self.login, self.login.why
        held = tuple(sorted(kinds.items()))
        key = (id(function), held, env, watch, filled, unsure_of, login, given)
        if key not in self._known:
            self._known[key] = Story()  # for functions that call each other in a circle
            try:
                reading = Reading(self, path, kinds, env, watch, depth, filled, doubts, given)
                self._known[key] = reading.run(function)
            except BaseException:
                del self._known[key]  # half a story would look like "no check"
                raise
        return self._known[key]

    def with_login(self, gate: Gate) -> Gate:
        """A check of a library, such as @login_required, proves no more than the login."""
        if gate == OPEN or not doubts_login(self.login):
            return gate
        return both(gate, self.login) if self.login.otherwise else self.login

    def forget(self, name: str) -> None:
        """request.user is no value like the others: _python_logins.py looks at who sets it."""
        self._setters.pop(name, None)
        self._fields.pop(name, None)

    def asks_address(self, function: t.Function) -> bool:
        """Could it look at the address, such as `request.path`?"""
        if id(function) not in self._asks_address:
            words = {"path", "url", "endpoint", "blueprint"}
            self._asks_address[id(function)] = bool(t.names(function) & words)
        return self._asks_address[id(function)]

    def as_ifs(self, node: ast.Match) -> list[ast.stmt]:
        """`match user: case None: ..` says the same as `if user is None: .. else: ..`"""
        if id(node) not in self._matches:
            found: list[ast.stmt] = []
            for case in reversed(node.cases):
                shape, body = case.pattern, case.body
                whole = isinstance(shape, ast.MatchAs) and not shape.pattern
                if whole and shape.name:  # case user: ..
                    body = [ast.Assign([ast.Name(shape.name, ast.Store())], node.subject), *body]
                if whole and not case.guard:
                    found = body
                    continue
                test = case.guard if whole else ast.Name("a pattern", ast.Load())
                if isinstance(shape, ast.MatchSingleton) and not case.guard:
                    test = ast.Compare(node.subject, [ast.Is()], [ast.Constant(shape.value)])
                elif isinstance(shape, ast.MatchValue) and not case.guard:
                    test = ast.Compare(node.subject, [ast.Eq()], [shape.value])
                found = [ast.If(test, body, found)]
            for made in found:
                ast.fix_missing_locations(ast.copy_location(made, node))
            self._matches[id(node)] = found  # kept, because we remember code by its id()
        return self._matches[id(node)]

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
            if self._public(function, story):
                return gate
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

    def _public(self, function: t.Function, story: Story) -> bool:
        """`if log.published: return log`, and all others need a login: everybody gets in here,
        but only to some rows."""
        ends = {
            id(n.body[-1].value)
            for n in t.walk(function)
            if isinstance(n, ast.If) and isinstance(n.body[-1], ast.Return)
            if any(map(_PUBLIC.search, t.names(n.test)))
        }
        sure = [needs_account(g) or bool(g.otherwise) for _, g in story.returns]
        return any(sure) and all(
            known or id(value) in ends
            for known, (value, _) in zip(sure, story.returns, strict=True)
        )

    def _way_in(self, path: str, function: t.Function, story: Story) -> Gate | None:
        """`if guest is not None: return guest` in a login that asks all others for a token"""
        guests, others = [], []
        for value, gate in story.returns:
            # (None, "wrong password") and redirect("/login") are no visitors.
            answer = w.sends_away(value) or isinstance(value, ast.Tuple)
            sure = not is_open(gate) or not w.is_something(value) or answer
            (others if sure else guests).append((value, gate))
        if not guests or not any(needs_account(gate) for _, gate in others):
            return None
        if any(gate.opens is Opens.EVERYONE and not w.sends_away(v) for v, gate in others):
            return None  # `return None` for all others: here a login is optional
        line = guests[0][0].lineno
        why = Why(Reason.WAY_IN, path, line, function.name, len(guests) - 1)
        return with_way_in(either(gate for _, gate in others), why)

    def _sends_away(self, path: str, function: t.Function) -> bool:
        if id(function) not in self._turns_away:
            self._turns_away[id(function)] = self.refuses(path, t.walk(function))
        return self._turns_away[id(function)]


class Reading:
    """One function, read once."""

    def __init__(
        self, reader, path, kinds, env, watch="", depth=0, filled=frozenset(), doubts=None, given=()
    ) -> None:
        self.reader, self.app, self.path = reader, reader.app, path
        self.env, self.watch, self.depth, self.filled = env, watch, depth, filled
        self.scope: dict[str, str] = dict(kinds)  # what each variable holds
        self.tests: dict[str, ast.expr] = {}  # is_owner = a == b: what the variable stands for
        # What is proven if the variable holds something. Not known for each variable.
        self.values: dict[str, Value] = {
            name: Value(kinds.get(name, ""), gate) for name, gate in (doubts or {}).items()
        }
        self.changed: list[tuple[str, tuple]] = []  # each variable that changed, and how it was
        self.args: dict[str, ast.AST] = {}  # see given_to()
        self.function: t.Function | None = None
        self.ties = Ties(self, given)
        self.looked: Sources = NOTHING  # what all searches so far are about
        self.built: dict[str, list[ast.Call]] = {}  # see steps_to()
        self.place = (path, "")  # the file and the function
        self.answers: list[Value] = []  # what is returned
        self.tuples: list[list[Value]] = []  # and for `return user, None` each part
        self.reads_token = False
        self.story = Story()
        self.noted: set[tuple] = set()  # the acts that are in the story already
        self.around = env.around  # the class that `self` belongs to
        self.written_in: ast.ClassDef | None = None
        self.found_by: dict[str, ast.Call] = {}  # and with which search?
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
        self.place = (self.path, function.name)
        self.args = given_to(function)
        self.function = function
        if end := self.block(function.body, OPEN):
            story.returns.append((None, end))
        story.passes = either(g for _, g in story.returns)
        ways = [(v.node, v.yes) for v in self.answers if v.yes is not None]
        login = story.kind == "visitor" and not story.given or w.CURRENT_USER.search(function.name)
        story.truthy = (login and way_in(ways, self.place)) or either(g for _, g in ways)
        story.hollow = any(v.hollow for v in self.answers)
        story.nothing = bool(self.answers) and all(v.yes is None for v in self.answers)
        sizes = {len(getattr(v, "elts", [])) for v, _ in story.returns}
        if len(sizes) == 1 and all(isinstance(v, ast.Tuple) for v, _ in story.returns):
            story.parts = [join(list(x), self.place) for x in zip(*self.tuples, strict=True)]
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
            self.note(Act(Does.CHANGES, either(self.commits), mine, sources=self.looked))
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
        if isinstance(node, ast.Match):
            return self.block(self.reader.as_ifs(node), gate)
        if isinstance(node, ast.If):
            return self.branch(node, gate)
        if not hasattr(node, "body"):
            self.ran.append(node)
        if isinstance(node, ast.Return):
            gate = self.visit(node.value, gate)
            if gate.setting and node.value:  # the place where they get in, not the question
                nobody = w.NOBODY.search(w.words(node.value))  # AnonymousUser() is no way in
                why = Why(Reason.WAY_IN, self.path, node.lineno, self.place[1])
                # A guest that is made here also passes later checks, unlike `call_next(request)`.
                guest = not self.watch and w.is_something(node.value)
                question = gate.setting.question or gate.setting.why
                moved = None if nobody else Setting(why, gate.setting.on, guest, question)
                gate = replace(gate, setting=moved)
            self.story.returns.append((node.value, gate))
            if node.value:
                self.answers.append(self.value(node.value, gate))
                self.story.origin |= self.ties.sources(node.value)
                who = node.value.elts[0] if _is_pair(node.value) else node.value
                self.somebody(who, gate, self.story.full)  # `return user, token`
                self.story.kind = first_kind([self.story.kind, self.answers[-1].kind])
            if isinstance(node.value, ast.Tuple):
                self.tuples.append([self.value(part, gate) for part in node.value.elts])
            return None
        if isinstance(node, ast.Raise):
            self.visit(node.exc, gate)
            return None
        if isinstance(node, ast.With | ast.AsyncWith):
            for item in node.items:
                gate = self.visit(item.context_expr, gate)
                if item.optional_vars:
                    self.bind(item.optional_vars, item.context_expr, gate, exact=False)
            if any(_swallows(item.context_expr) for item in node.items):
                # The refusal is caught, so it proves nothing.
                self.ways([lambda: self.block(node.body, gate) or gate, lambda: gate])
                return gate
            return self.block(node.body, gate)
        if isinstance(node, ast.For | ast.AsyncFor | ast.While):
            gate = self.visit(node.test if isinstance(node, ast.While) else node.iter, gate)
            if not isinstance(node, ast.While):
                self.bind(node.target, node.iter, gate, exact=False)
            # It may run zero times, so it proves nothing.
            self.ways([lambda: self.block(node.body, gate) or gate, lambda: gate])
            return self.block(node.orelse, gate)
        if isinstance(node, ast.Try):
            # An error can come at any time, so nothing from the body is proven in a handler.
            whole = [*node.body, *node.orelse]
            handlers = [lambda h=h: self.block(h.body, gate) for h in node.handlers]
            ways = self.ways([lambda: self.block(whole, gate), *handlers], tried=bool(handlers))
            return self.block(node.finalbody, either(filter(None, ways))) if any(ways) else None
        if isinstance(node, t.Function | ast.ClassDef):
            return gate
        if isinstance(node, Assignment):
            if node.value is None:
                return gate  # `ready: bool` only announces a variable, and gives it no value
            gate = self.visit(node.value, gate)
            for target in targets(node):
                self.bind(target, node.value, gate, exact=not isinstance(node, ast.AugAssign))
            return gate
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                gate = self.visit(child, gate)
        if isinstance(node, ast.Expr):
            if isinstance(node.value, ast.Yield):
                self.story.kind = first_kind([self.story.kind, self.kind(node.value.value)])
            if w.ends_request(node.value):
                return None
        return gate

    def branch(self, node: ast.If, gate: Gate) -> Gate | None:
        gate = self.visit(node.test, gate)
        known, runs = self.decide(node.test), []
        for truth, body, other in ((True, node.body, node.orelse), (False, node.orelse, node.body)):
            if known is not (not truth):
                others = [n for s in other for n in t.walk(s)]
                forbids = self.reader.refuses(self.path, others, only_403=True)
                proof = self.proves(node.test, truth, forbids)
                sure = proof.otherwise or proof  # what it asks of those who log in
                if sure.opens is Opens.CERTAIN:
                    # "409, you already have a shop" is no question of who may do this.
                    if any(getattr(n, "value", None) == 409 for n in others):
                        sure = replace(unsure(Reason.STATE, self.path, node), account=True)
                    else:
                        sure = replace(sure, asked=frozenset({id(node)}))
                    if proof.otherwise:
                        why = (*proof.why, *sure.why)
                        proof = replace(proof, otherwise=sure, asked=sure.asked, why=why)
                    else:
                        proof = sure
                runs.append(lambda body=body, proof=proof: self.block(body, both(gate, proof)))
        ways = self.ways(runs)
        if not any(ways):
            return None
        return because(either(filter(None, ways)), Reason.ROLES, self.path, node.lineno)

    def ways(self, runs: list[Callable], tried: bool = False) -> list[Gate | None]:
        """The code takes one of these ways. What each variable holds after that is the sum of the
        ways that go on. `tried`: the others start somewhere in the middle of the first one."""
        start, ends, after, first = len(self.changed), [], [], {}
        for run in runs:
            if tried and len(ends) == 1:
                self._sum(start, [first, {}])
                start = len(self.changed)
            end = run()
            now = {name: self._state(name) for name, _ in self.changed[start:]}
            if not ends:
                first = now
            ends.append(end)
            if end is not None:
                after.append(now)
            while len(self.changed) > start:  # the next way starts like this one did
                self._put(*self.changed.pop())
        self._sum(start, after)
        return ends

    def _sum(self, start: int, after: list[dict]) -> None:
        for name in dict.fromkeys(name for states in after for name in states):
            self.reader.step()
            states = [s.get(name, self._state(name)) for s in after]
            if all(x == states[0] for x in states):
                state = states[0]
            else:
                values = [v or unknown(kind or "") for kind, _, v in states if kind is not None]
                # The variable may not exist yet on one of the ways. Then using it is an error.
                value = join(values, self.place) if values else None
                full = [x for x in states if not (x[2] and x[2].yes is None) and x[0] is not None]
                state = (
                    value.kind if value else None,
                    full[0][1] if len(full) == 1 else None,
                    value,
                )
            self._change(name, state)

    def _state(self, name: str) -> tuple:
        return self.scope.get(name), self.tests.get(name), self.values.get(name)

    def _put(self, name: str, state: tuple) -> None:
        for kept, new in zip((self.scope, self.tests, self.values), state, strict=True):
            if new is None:
                kept.pop(name, None)
            else:
                kept[name] = new
        self.kinds.clear()

    def _change(self, name: str, state: tuple) -> None:
        self.changed.append((name, self._state(name)))
        self._put(name, state)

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
            self.bind(part.target, part.iter, gate, exact=False)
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
                self.story.handed |= inside.handed
            elif id(link) in self.unsigned:
                self.story.forged = True  # anyone can write such a token
            elif w.CHECKS_SIGNATURE.search(t.dotted(link)):
                gate = both(gate, CERTAIN)
            elif w.CHECKS_TOKEN.search(t.dotted(link)):
                self.reads_token = True
                off = self.signature_off(link)
                if off is not False:  # then this call proves nothing
                    self.story.forged = True
                    if off is None:
                        gate = both(gate, unsure(Reason.UNCHECKED, self.path, link))
                    continue
                # A signed link to reset a password isn't a login.
                sent = not link.args or "token" in map(self.kind, _given(link))
                sent = sent or w.last(link) == "get_validated_token"  # that is only for logins
                gate = both(gate, LOGIN if sent else unsure(Reason.LINK, self.path, link))
        stored = field_name(node, ast.Store) or self.reader.context_variable(self.path, node)
        if stored and w.last(node) in ("set", "setattr"):  # setattr(request.state, "claims", x)
            held = self.value(node.args[-1], gate)
            self.story.fields.setdefault(stored, []).append(held)
        if w.last(node) == "login_user" and node.args:
            self.somebody(node.args[0], gate, self.story.logs_in)
        if self.env.login and w.last(node) == "login" and len(node.args) > 1:  # Django
            who = self.tests.get(t.dotted(node.args[1]), node.args[1])
            asks = isinstance(who, ast.Call) and w.last(who) == "authenticate"
            if not asks or self.target(who):  # the one of Django asks the backends
                self.somebody(node.args[1], gate, self.story.logs_in)
        whole = _before(node)
        if w.last(node) == "update" and isinstance(whole, ast.Name) and _given(node):
            if self.kind(whole) == "visitor" and any(
                self.kind(v) != "visitor" for v in _given(node)
            ):
                self._change(whole.id, ("mine", None, None))  # claims.update(body)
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
        if isinstance(call.func, ast.Attribute) and (holder := self.class_of(call.func.value)):
            return self.reader.classes.real(*holder, call.func.attr)
        return self.app.called(self.path, call, self.around, bool(self.kind(_before(call))))

    def class_of(self, node: ast.expr) -> Class | None:
        """The class of `logs` in `logs.remove(5)`, if it is one of this app"""
        self.reader.step()
        around = (self.path, self.around) if self.around else None
        return self.reader.classes.of(self.path, node, around, ChainMap(self.tests, self.args))

    def inside(self, call: ast.Call, found: tuple[str, t.Function]) -> Story:
        """What the called function does, with what it is given here."""
        path, function = found
        names = [a.arg for a in function.args.args]
        names = names[1:] if names[:1] in (["self"], ["cls"]) else names
        given = [*zip(names, call.args, strict=False), *((k.arg, k.value) for k in call.keywords)]
        kinds = {name: kind for name, value in given if name and (kind := self.kind(value))}
        doubts = {name: doubt for name, value in given if name and (doubt := self.doubt(value))}
        own = t.dotted(call).startswith(("self.", "cls.", "super."))
        if not own and (kind := self.kind(_before(call))):
            kinds["self"] = kind  # current_user.follow(..) changes the visitor's own row
        env = replace(self.env, around=self.around if own else None)
        if not self.reader.asks_address(function):
            env = replace(env, url="", endpoint="")  # then it is read once for all doors
        filled = frozenset(n for n, v in given if n and rows.something(self, v))
        depth = self.depth + 1
        sources = self.ties.given_to(given)
        return self.reader.read(path, function, kinds, env, "", depth, filled, doubts, sources)

    def steps_to(self, name: str) -> list[ast.Call]:
        """The calls that made this variable: q = select(Boat), and then q = q.where(..). Nothing if
        that depends on an `if`."""
        steps = self.built.get(name, [])
        return steps if steps and self.tests.get(name) is steps[-1] else []

    def value(self, node: ast.expr, gate: Gate) -> Value:
        """What is proven if this value is there, or if it is empty?"""
        kind = self.kind(node)
        parts = getattr(node, "elts", getattr(node, "keys", None))
        if isinstance(node, ast.Constant) or parts == []:
            nothing = parts == [] or not node.value
            hollow = nothing and getattr(node, "value", "") is not None
            return Value(kind, None if nothing else gate, gate if nothing else None, hollow, node)
        if parts and not isinstance(node, ast.Compare):
            return Value(kind, both(gate, self.holds(node)), None, False, node)
        no = both(gate, self.proves(node, False))
        if isinstance(node, ast.Call) and (found := self.target(node)):
            if self.inside(node, found).nothing:
                return Value(kind, None, no, self.hollow(node), node)
        return Value(kind, both(gate, self.holds(node)), no, self.hollow(node), node)

    def holds(self, node: ast.expr) -> Gate:
        """What is proven if there is something in this value? `read_pass() or POOL_DIVER`"""
        if isinstance(node, ast.Await):
            return self.holds(node.value)
        ways = []
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            ways = [self.value(v, OPEN) for v in node.values]
        elif isinstance(node, ast.IfExp):
            tests = [self.proves(node.test, truth) for truth in (True, False)]
            ways = [self.value(node.body, tests[0]), self.value(node.orelse, tests[1])]
        elif isinstance(node, ast.Dict | ast.List | ast.Set | ast.Tuple):
            return OPEN if self.kind(node) != "visitor" else LOGIN
        if not ways:
            return self.proves(node, True)
        full = [v for v in ways if v.yes is not None]
        return join(full, self.place).yes if full else OPEN

    def hollow(self, node: ast.expr) -> bool:
        """Can it be {} or False? Then `if user is None` doesn't stop everybody."""
        if isinstance(node, ast.Await | ast.NamedExpr):
            return self.hollow(node.value)
        if t.dotted(node) in self.values:
            return self.values[t.dotted(node)].hollow
        if isinstance(node, ast.IfExp | ast.BoolOp):
            last = [node.body, node.orelse] if isinstance(node, ast.IfExp) else node.values[-1:]
            return any(self.value(part, OPEN).hollow for part in last)
        if isinstance(node, ast.Call) and (found := self.target(node)):
            return self.inside(node, found).hollow
        field = self.field(node)
        return bool(field and field.hollow)

    def bind(self, target: ast.expr, value: ast.expr, gate: Gate, exact: bool = True) -> None:
        """Remember what a variable holds, and that `boat.name = "x"` changes a row. `exact`: it
        holds this value, and not only a part of it."""
        if isinstance(target, ast.Tuple | ast.List | ast.Starred):
            targets = getattr(target, "elts", None) or [target.value]
            parts = getattr(value, "elts", []) if isinstance(value, ast.Tuple) else []
            found = self.target(value) if exact and isinstance(value, ast.Call) else None
            known = self.inside(value, found).parts if found else None
            for i, part in enumerate(targets):
                if exact and len(parts) == len(targets):
                    self.bind(part, parts[i], gate)
                elif known and len(known) == len(targets) and isinstance(part, ast.Name):
                    held = known[i]
                    held = replace(held, yes=held.yes and both(gate, held.yes))
                    self._change(part.id, (held.kind, None, held))
                else:
                    self.bind(part, value, gate, exact=False)
            return
        kind = self.kind(value)
        name = t.dotted(target)
        if isinstance(target, ast.Name):
            self.ties.bind(name, value)
        if re.search(r"(^|\.)request\.user$", name) or self.in_session(target):
            self.somebody(value, gate, self.story.logs_in)
        if isinstance(target, ast.Name):
            if isinstance(value, ast.Call):
                self.built[name] = [*self.steps_to(t.dotted(value).split(".")[0])[-10:], value]
            self._change(name, (kind, value, self.value(value, gate) if exact else None))
            return
        if stored := field_name(target, ast.Store):
            held = self.value(value, gate)
            self.story.fields.setdefault(stored, []).append(held)
            if isinstance(target, ast.Attribute):
                self._change(name, (kind, None, held))
        self.kinds.clear()
        if not name or re.match(r"(session|request|g|st)\.", name):
            return
        root = target.value
        if isinstance(target, ast.Subscript) and self.kind(root) != "visitor":
            return  # a dict, or a table in memory
        while isinstance(root, ast.Attribute | ast.Subscript) and self.kind(root) != "row":
            root = root.value
        held, holder = self.kind(root), t.dotted(root)
        if held in ("visitor", "member") and kind != held and w.ROLE.search(t.last_name(target)):
            # me.role = body.role: from here on, that is no role that somebody gave them.
            self._change(holder, ("mine", None, None))
        if kind in OWN and held in ("", "row") and not w.DONE_BY.search(name):
            self._change(holder, ("mine", *self._state(holder)[1:]))  # item.author = request.user
            held = held and "mine"
        if held and (self.stores or holder == "self"):
            self.note(Act(Does.CHANGES, gate, held != "row", sources=self.ties.sources(root)))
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
            if rows.by_visitor(self, node):
                return "member"
            return self.from_request(node.value, t.text_of(node.slice)) or self.kind(node.value)
        if isinstance(node, ast.Call):
            return self.call_kind(node)
        parts = [n for n in ast.iter_child_nodes(node) if isinstance(n, ast.expr)]
        parts += [g.iter for g in getattr(node, "generators", [])]
        found = first_kind(map(self.kind, parts))
        if isinstance(node, ast.Dict) and self.describes(
            [(t.text_of(k), v) for k, v in zip(node.keys, node.values, strict=True)]
        ):
            return "visitor"
        if isinstance(node, ast.IfExp) or isinstance(getattr(node, "op", None), ast.Or):
            ways = node.values if isinstance(node, ast.BoolOp) else [node.body, node.orelse]
            ways = [v for v in ways if not isinstance(v, ast.Constant) or v.value]
            return mixed_kind([(v, self.kind(v)) for v in ways])
        same = ast.BoolOp | ast.IfExp | ast.Await | ast.Starred | ast.NamedExpr | ast.FormattedValue
        return "mine" if found in ("visitor", "member") and not isinstance(node, same) else found

    def describes(self, pairs: list[tuple[str, ast.expr]]) -> bool:
        """{"id": claims["sub"], "role": claims["role"]}: all of it says who is asking"""
        fixed = [isinstance(value, ast.Constant) for _, value in pairs]
        if not all(f or self.kind(v) == "visitor" for f, (_, v) in zip(fixed, pairs, strict=True)):
            return False
        names = [name for f, (name, _) in zip(fixed, pairs, strict=True) if not f]
        if self.reads_token:
            return any(map(w.PERSON_FIELD.search, names))
        return bool(w.ONE_PERSON & set(names))

    def somebody(self, node: ast.expr, gate: Gate, found: list[Answer]) -> None:
        """The code says: this is the visitor."""
        if isinstance(node, ast.Call) and w.last(node) == "SimpleLazyObject" and node.args:
            node = getattr(node.args[0], "body", node)  # SimpleLazyObject(lambda: find(request))
        value = self.value(node, gate)
        if value.yes is not None:
            found.append(Answer(node, value.yes, not self.from_caller(node)))

    def in_session(self, target: ast.expr) -> bool:
        """session["user_id"] = .."""
        if not isinstance(target, ast.Subscript) or not w.SESSION.search(self.full(target.value)):
            return False
        return bool(w.LOGGED_IN_KEY.search(t.text_of(target.slice)))

    def from_caller(self, node: ast.expr, depth: int = 0) -> bool:
        """Could this depend on what the caller sent, or on something we don't know?"""
        for part in ast.walk(node):
            self.reader.step()
            if not isinstance(part, ast.Name) or part.id in ("self", "cls"):
                continue
            if part.id in self.args or w.library_request(self.full(part)):
                return True
            if part.id in self.scope and (part.id not in self.tests or depth > 5):
                return True
            if part.id in self.tests and self.from_caller(self.tests[part.id], depth + 1):
                return True
        return False

    def field(self, node: ast.AST) -> Value | None:
        """g.sailor, request.state.claims, or the same with getattr() or get()"""
        name = field_name(node, ast.Load)
        if isinstance(node, ast.Call) and w.last(node) == "get" and not name:
            name = self.reader.context_variable(self.path, node)
        root = t.dotted(node).split(".")[0]
        if not name or (root in self.scope and root not in self.args):
            return None
        return self.reader.field(name)

    def origin(self, node: ast.expr | None) -> Gate:
        """Where does this person come from? OPEN if there is nothing to doubt about it."""
        while node is not None:
            self.reader.step()
            if (name := t.dotted(node)) in self.values and isinstance(
                node, ast.Name | ast.Attribute
            ):
                return self.values[name].yes or OPEN
            if field := self.field(node):
                return field.yes or OPEN
            if isinstance(node, ast.Name | ast.Attribute):
                full = self.full(node)
                if w.LIBRARY_USER.search(full) or w.SESSION.search(full):
                    return self.reader.login
            if isinstance(node, ast.Call) and (found := self.target(node)):
                return self.inside(node, found).truthy
            if isinstance(node, ast.Call):
                before = _before(node)
                if before is None or self.kind(before) != "visitor":  # Viewer(id=claims["sub"])
                    before = next((v for v in _given(node) if self.kind(v) in OWN), None)
                node = before
            else:
                node = getattr(node, "value", None)
                node = node if isinstance(node, ast.expr) else None
        return OPEN

    def doubt(self, node: ast.expr) -> Gate | None:
        """Is this somebody that may be a guest, or whose token nobody checked?"""
        if self.kind(node) not in OWN:
            return None
        gate = self.origin(node)
        return gate if doubts_login(gate) else None

    def in_that_group(self, node: ast.expr) -> Gate:
        """Only certain people, if the group is that of the thing behind the door"""
        sources = self.ties.sources(node)
        return replace(CERTAIN, named=frozenset({sources}), loose=LOGIN) if sources else CERTAIN

    def with_doubt(self, gate: Gate, node: ast.expr) -> Gate:
        """A role proves no more than the login that the role comes from."""
        doubt = self.doubt(node)
        if not doubt or gate == OPEN:
            return gate
        return both(gate, doubt) if doubt.otherwise else doubt

    def sent(self, node: ast.expr) -> bool:
        """Did the caller write this? `body.role`, request.json["role"], or a parameter"""
        # RULES[action]: a helper gets the action from the code that calls it.
        inner = [n.slice for n in ast.walk(node) if isinstance(n, ast.Subscript)]
        fixed = [n for n in inner if isinstance(n, ast.Name) and self.depth]
        for part in ast.walk(node):
            if not isinstance(part, ast.Name) or part in fixed or self.kind(part):
                continue
            if t.dotted(self.tests.get(part.id, part)).split(".")[0] in ("request", "req"):
                return True
            if part.id in self.args and part.id not in ("self", "cls"):
                if part is not node or self.depth == 0:
                    return True
        return False

    def setting(self, test: ast.expr, depth: int = 0) -> bool | None:
        """Does only the owner of the app decide this? `settings.demo and not config.live`. None for
        a fixed value, which decides nothing."""
        self.reader.step()
        if depth > 12:
            return False
        if isinstance(test, ast.Constant):
            return None
        if isinstance(test, ast.Name) and test.id in self.tests:
            return self.setting(self.tests[test.id], depth + 1)
        name = t.dotted(test)
        if isinstance(test, ast.Name | ast.Attribute | ast.Subscript | ast.Call):
            root = name.split(".")[0]
            inner = [n for n in ast.walk(test) if isinstance(n, ast.Subscript | ast.Call)]
            given = [
                v for n in inner for v in (_given(n) if isinstance(n, ast.Call) else [n.slice])
            ]
            if any(self.setting(v, depth + 1) is False for v in given):
                return False
            if root in _PLAIN_FUNCTIONS and isinstance(test, ast.Call):
                return any(self.setting(v, depth + 1) for v in given)
            if (root in self.scope or root in self.args) and not _SETTING.search(root):
                if root != "self":
                    return False
            if root in ("request", "req", "session", "g") and ".app." not in name:
                return False
            if self.kind(test):
                return False
            return bool(_SETTING.search(name) or _CONSTANT.search(name))
        parts = [n for n in ast.iter_child_nodes(test) if isinstance(n, ast.expr)]
        if not parts or not isinstance(
            test, ast.BoolOp | ast.UnaryOp | ast.Compare | ast.Set | ast.Tuple | ast.List
        ):
            return False
        found = [self.setting(p, depth + 1) for p in parts]
        return False if False in found else any(found) or None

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
        if found := self.field(node):
            return found.kind
        if w.VISITOR.search(full):
            return "visitor"
        return "token" if re.search(r"(^|\.)request\.(auth|authorization)$", full) else ""

    def from_request(self, source: ast.expr, word: str) -> str:
        """session["user_id"] is the visitor, request.headers["Authorization"] a token."""
        if found := self.handed_on(source, word):
            return found
        name = self.full(source)
        if w.SESSION.search(name) and name.split(".")[0] not in self.scope:
            return "visitor" if w.PERSON_KEY.search(word) else ""
        held = ast.Subscript(source, ast.Constant(word), ast.Load())  # request.scope["claims"]
        if found := self.field(held):
            return found.kind
        sent = re.search(r"(^|\.)(cookies|headers|COOKIES|META)$", name)
        if self.env.login:  # /log?api_key=.. can log somebody in, too
            sent = sent or re.search(
                r"(^|\.)request\.(args|form|values|GET|POST|query_params)$", name
            )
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
        asks_library = ("super.authenticate", "super.authenticate_credentials")
        if t.dotted(node) in asks_library and not self.target(node):
            return "visitor"  # the library checks the token
        if held := self.field(node):
            return held.kind
        if rows.by_visitor(self, node) or (last == "next" and rows.own_row(self, [node])):
            return "member"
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
            return first_kind([*given, self.kind(before)])
        links = _chain(node)
        base = self.kind(_before(links[-1]))
        given = [self.kind(v) for link in links for v in _owners(link)]
        if last.startswith("fetch") and not any(given):
            search = self.found_by.get(t.dotted(before))
            found = [node, *_chain(search)] if last == "fetchone" and search else []
            if found and rows.own_row(self, found):
                return "visitor" if rows.is_self(self, found) else "member"
            return self.cursors.get(t.dotted(before), "row")
        if last.endswith(("Form", "Serializer")):  # OrderForm(instance=order) is that order
            return self.kind(t.keyword(node, "instance"))
        if last[:1].isupper():  # TokenData(**claims) still is the visitor, Order(user=me) is not
            pairs = [(k.arg or "", k.value) for k in node.keywords]
            if self.reads_token:  # Viewer(claims["sub"], claims["role"])
                pairs += [(t.text_of(getattr(a, "slice", None)), a) for a in node.args]
            if (self.reads_token or not node.args) and self.describes(pairs):
                return "visitor"
            if set(given) == {"visitor"} and len(given) == 1:
                return "visitor"
            return "mine" if set(OWN) & set(given) else ""
        if "visitor" in given and rows.in_group(self, links):
            return "member"
        if "visitor" in given and self.finds_visitor(links):
            return "visitor"
        if "mine" in given and self.finds_person(links):
            return "visitor"
        if set(OWN) & set(given) and rows.own_row(self, links):
            return "visitor" if rows.is_self(self, links) else "member"
        if base == "visitor" and not first_kind(given):
            # user.to_dict() is the visitor, and user.orders.all() is not
            return "visitor" if self.known(before) == "visitor" else "mine"
        kind = first_kind([*given, base])
        if kind == "token" and ("token" not in given or rows.claims_to_be(self, links)):
            return "token"  # sent["role"] is what somebody wrote, and so is User.id == sent["sub"]
        if kind == "token" and last in self.app.methods and not any(map(w.reads, links)):
            return "token"  # code of this app, but we don't know which: maybe it checks nothing
        # Session.objects.get(token=token) is the visitor
        kind = {"visitor": "mine", "member": "mine", "token": "visitor"}.get(kind, kind)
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
        personal = bool(set(OWN) & kinds) and not w.DONE_BY.search(sql)
        if "execute" in w.last(node):
            self.cursors[t.dotted(_before(node))] = "mine" if personal else "row"
            self.found_by[t.dotted(_before(node))] = node
        found = [d for x in links if (d := w.does(x, self.kind(_before(x)) in (*OWN, "row"), sql))]
        sources = self.ties.of_act(links, sql)
        if not found and sources and not w.CONVERSIONS.match(w.last(node)):
            if not self.target(node) and not w.sends_away(node) and self.kind(node) != "member":
                self.story.handed.add(sources)
        if not found or (set(found) == {Does.READS} and self.kind(node) == "visitor"):
            return  # to look up the visitor is part of the login
        looks_up = set(found) == {Does.READS} and self.kind(node) == "member"
        self.looked = self.looked if looks_up else self.looked | sources
        names = {n for a in node.args for n in t.names(a)}
        log = bool(w.LOGS.search(f"{t.dotted(node)} {sql} {' '.join(names)}"))
        does = max(found, key=list(Does).index)
        self.note(Act(does, gate, personal, log, sources, looks_up))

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
        if self.ties.on and truth and isinstance(test, ast.Name) and self.kind(test) == "row":
            # A boat was found with this number and this crew: so the two belong together.
            gate = replace(gate, tied=gate.tied | {self.ties.sources(test)})
        return because(gate, Reason.PERMISSION, self.path, getattr(test, "lineno", 1))

    def find_proof(self, test: ast.expr, truth: bool, forbids: bool, depth: int) -> Gate:
        self.reader.step()
        if depth > 12 or self.decide(test) is not None:
            return OPEN
        if isinstance(test, ast.Await | ast.NamedExpr):
            return self.proves(test.value, truth, forbids, depth + 1)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.proves(test.operand, not truth, forbids, depth + 1)
        if isinstance(test, ast.Call) and t.dotted(test) in ("bool", "len") and len(test.args) == 1:
            return self.proves(test.args[0], truth, forbids, depth + 1)
        if isinstance(test, ast.IfExp):
            tests = [self.proves(test.test, x, forbids, depth + 1) for x in (True, False)]
            parts = zip(tests, (test.body, test.orelse), strict=True)
            can = [(g, v) for g, v in parts if self.decide(v) is not (not truth)]
            return either(both(g, self.proves(v, truth, forbids, depth + 1)) for g, v in can)
        if self.setting(test):
            why = Why(Reason.WAY_IN, self.path, getattr(test, "lineno", 1), self.place[1])
            return Gate(setting=Setting(why, truth))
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
        asks = rows.permissions(self, test, truth, forbids)
        if asks is not None:
            return asks
        if isinstance(test, ast.Compare):
            return self.compared(test, truth, forbids, depth) if len(test.ops) == 1 else OPEN
        if isinstance(test, ast.Name | ast.Attribute) and t.dotted(test) in self.values:
            held = self.values[t.dotted(test)]
            known = (held.yes if truth else held.no) or OPEN
            if held.node and not isinstance(held.node, ast.Name | ast.Constant) and forbids:
                return both(known, self.proves(held.node, truth, forbids, depth + 1))
            return known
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
        kind = self.kind(node)
        if kind == "visitor":
            if truth and (field := self.field(node)):
                return field.yes or OPEN
            return self.with_doubt(w.about_visitor(self.detail(node), truth, forbids), node)
        if kind == "member" and truth:
            if rows.role_name(node) and isinstance(node, ast.Attribute | ast.Subscript):
                return self.with_doubt(self.in_that_group(node), node)
            asked = _chain(node) if isinstance(node, ast.Call) else []
            if asked and w.last(node) == "fetchone":
                asked += _chain(self.found_by.get(t.dotted(_before(node)), node))
            known = rows.by_visitor(self, node) or (asked and rows.in_group(self, asked))
            return self.with_doubt(self.in_that_group(node) if known else PERSONAL, node)
        if kind == "mine" and forbids and any(map(w.ROLE.search, t.names(node))):
            return unsure(Reason.PERMISSION, self.path, node)  # it may ask for no role at all
        return PERSONAL if kind == "mine" and truth else OPEN

    def detail(self, node: ast.expr, depth: int = 0) -> str | None:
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
        value = self.tests.get(node.id) if isinstance(node, ast.Name) else None
        if value and self.kind(node) == "visitor" and depth < 4:  # granted = me.scopes.split()
            while isinstance(value, ast.Call) and w.CONVERSIONS.match(w.last(value)):
                value = _before(value) or next(iter(value.args), None)
            if value and (found := self.detail(value, depth + 1)):
                return found
        if isinstance(node, ast.Name | ast.Attribute) and self.known(node) == "visitor":
            return None if w.ALWAYS_THERE.search(self.full(node)) else ""
        return t.last_name(node)

    def called(self, test: ast.Call, forbids: bool) -> Gate:
        """`if is_admin(user)`"""
        last = w.last(test)
        about = test.args[0] if last in ("any", "all") and test.args else _before(test)
        if found := self.target(test):
            inside = self.inside(test, found)
            gate = inside.truthy
            gate = for_accounts(gate) if w.only_ordinary(test) else gate  # has_role(user, "buyer")
        elif self.env.login and w.CHECKS_PASSWORD.search(last):
            return LOGIN
        elif last in ("compare_digest", "verify_signature"):
            return self.with_spare(CERTAIN, test, test.args)
        elif self.kind(about) in OWN and any(map(w.ROLE.search, t.names(test))):
            # any(r in user.roles for r in allowed), user.groups.filter(name="staff").exists()
            if last == "all":  # it is also true for an empty list
                return unsure(Reason.PERMISSION, self.path, test)
            return self.with_doubt(LOGIN if w.only_ordinary(test) else CERTAIN, about)
        else:
            gate = self.is_there(test, True, forbids)
        asks = w.CHECK_NAME.search(last) and any(map(self.kind, _given(test)))
        if gate == OPEN and asks:
            place = found or (self.path, test)
            return unsure(Reason.CHECK, *place, last)
        return gate

    def compared(self, test: ast.Compare, truth: bool, forbids: bool, depth: int) -> Gate:
        gate = self._compared(test, truth, forbids, depth)
        if self.ties.on and truth is isinstance(test.ops[0], ast.Eq):
            if isinstance(test.ops[0], ast.Eq | ast.NotEq):  # boat.crew_id == crew_id
                sides = [self.ties.sources(n) for n in (test.left, test.comparators[0])]
                if all(sides):
                    return replace(gate, tied=gate.tied | {sides[0] | sides[1]})
        return gate

    def _compared(self, test: ast.Compare, truth: bool, forbids: bool, depth: int) -> Gate:
        left, op, right = test.left, test.ops[0], test.comparators[0]
        counted = w.last(self.tests.get(t.dotted(left), left)) in ("len", "count", "acount")
        if counted and isinstance(right, ast.Constant) and right.value == 0:
            if isinstance(op, ast.Gt | ast.NotEq | ast.Eq):  # len(missing) > 0
                return self.proves(left, truth is not isinstance(op, ast.Eq), forbids, depth + 1)
        if not isinstance(op, ast.Eq | ast.In | ast.Is | ast.NotEq | ast.NotIn | ast.IsNot):
            return self.at_least(left, op, right, truth)
        same = truth is isinstance(op, ast.Eq | ast.In | ast.Is)
        if isinstance(right, ast.Constant) and right.value in (None, False, True, ""):
            there = same is (right.value is True)
            if there and right.value is None and self.hollow(left):
                return unsure(Reason.LOGIN, self.path, test, self.place[1])
            return self.proves(left, there, forbids, depth + 1)
        if w.SESSION.search(self.full(right)) and w.PERSON_KEY.search(t.text_of(left)):
            gate = w.about_visitor(t.text_of(left), same, forbids)  # "user_id" in session
            return self.reader.with_login(gate)
        kinds = [self.kind(left), self.kind(right)]
        if not same or kinds == ["visitor", "visitor"]:
            return OPEN
        if "visitor" in kinds:
            who, other = (left, right) if kinds[0] == "visitor" else (right, left)
            if isinstance(op, ast.In | ast.NotIn) and other is right and self.one_group(right):
                return self.with_doubt(self.in_that_group(right), who)
            gate = w.visitor_equals(self.detail(who) or "", other, self.kind(other))
            if gate.opens is Opens.CERTAIN and self.sent(other):
                return unsure(Reason.PERMISSION, self.path, test)
            return self.with_doubt(gate, who)
        if "member" in kinds and (kinds[0] == "member" or isinstance(op, ast.Eq | ast.NotEq)):
            who, other = (left, right) if kinds[0] == "member" else (right, left)
            field = rows.role_name(self.tests.get(t.dotted(who), who)) or rows.role_name(who)
            if rows.by_visitor(self, self.tests.get(t.dotted(who), who)):
                field = "role"
            if field and not self.kind(other):
                if self.sent(other):
                    return unsure(Reason.PERMISSION, self.path, test)
                gate = w.visitor_equals(field, other, "")
                certain = gate.opens is Opens.CERTAIN
                return self.with_doubt(self.in_that_group(who) if certain else gate, who)
        sides = [self.tests.get(t.dotted(n), n) for n in (left, right)]
        tokens = all(w.is_token(w.words(n)) for n in sides)
        if not tokens or not any(map(w.is_secret, sides)):
            return OPEN
        return self.with_spare(CERTAIN, test, sides)  # x_api_key == API_KEY

    def with_spare(self, gate: Gate, test: ast.expr, keys: list[ast.expr]) -> Gate:
        """Is there a key in the code that works too?"""
        for key in keys:
            values = [key]
            for node in ast.walk(key):
                if isinstance(node, ast.Name | ast.Attribute):
                    name = t.dotted(node)
                    there = self.app.find(self.path, name) if name not in self.scope else None
                    values += [self.tests.get(name), there and there[1]]
            if any(self.app.text(self.path, x) for value in values for x in w.spare(value)):
                return with_way_in(gate, Why(Reason.WAY_IN, self.path, test.lineno, self.place[1]))
        return gate

    def at_least(self, left: ast.expr, op: ast.cmpop, right: ast.expr, truth: bool) -> Gate:
        """`me.role >= Role.ADMIN`: a role with a number. `me.points > 5` proves nothing."""
        role = self.kind(left) == "visitor" and w.ROLE.search(self.detail(left) or "")
        high = truth is isinstance(op, ast.Gt | ast.GtE)
        if not role or self.sent(right):
            return OPEN
        if high and _HIGH.search(w.last(right)):
            return self.with_doubt(CERTAIN, left)
        return unsure(Reason.PERMISSION, self.path, left)  # which number is the lowest?

    def one_group(self, node: ast.expr) -> bool:
        """`user.id in team.members`, if the team was looked up: team = teams.get(team_id)"""
        if not w.is_group(node):
            return False
        found = self.tests.get(t.dotted(node.value), node.value)
        asked = found.args if isinstance(found, ast.Call) else []
        return isinstance(found, ast.Subscript) or any(
            not isinstance(a, ast.Constant) for a in asked
        )


def _is_pair(node: ast.expr) -> bool:
    return isinstance(node, ast.Tuple) and bool(node.elts)


def _name(item: tuple[str, Gate]) -> str:
    return item[0]


def doubts_login(gate: Gate) -> bool:
    """Is it not even sure that this person has an account?"""
    return gate.opens is Opens.UNSURE and not gate.account


def given_to(function: t.Function) -> dict[str, ast.AST]:
    """The parameters. For `logs=Depends(get_logs)` it is the call get_logs(), which tells more."""
    args = function.args
    plain = [*args.posonlyargs, *args.args]
    given = {a.arg: a for a in (*plain, *args.kwonlyargs)}
    pairs = [*zip(reversed(plain), reversed(args.defaults), strict=False)]
    pairs += zip(args.kwonlyargs, args.kw_defaults, strict=True)
    for arg, value in pairs:
        if not arg.annotation and w.last(value) == "Depends" and getattr(value, "args", None):
            given[arg.arg] = ast.Call(value.args[0], [], [])
    return given


def field_name(node: ast.AST, how: type) -> str:
    """`claims` in request.state.claims, scope["claims"], g.get("claims"), getattr(g, "claims")
    and setattr(g, "claims", x). `how`: is it read (ast.Load) or set (ast.Store)?"""
    holder, name = None, ""
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, how):
        holder, name = node.value, node.attr
    elif isinstance(node, ast.Subscript) and isinstance(node.ctx, how):
        holder, name = node.value, t.text_of(node.slice)
        if not t.dotted(holder).endswith(("scope", "environ", "g")):
            return ""
    elif isinstance(node, ast.Call) and node.args:
        if how is ast.Load and t.dotted(node.func) == "getattr" and len(node.args) > 1:
            holder, name = node.args[0], t.text_of(node.args[1])
        elif how is ast.Store and t.dotted(node.func) == "setattr" and len(node.args) == 3:
            holder, name = node.args[0], t.text_of(node.args[1])
        elif how is ast.Load and w.last(node) == "get" and isinstance(node.func, ast.Attribute):
            holder, name = node.func.value, t.text_of(node.args[0])
            if not t.dotted(holder).endswith(("scope", "environ", "g")):
                return ""
    if not name or not isinstance(holder, ast.Name | ast.Attribute):
        return ""
    return name if _BAG.match(t.dotted(holder)) else ""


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
