"""Checks around a door: decorators and hooks. And how a door is put together."""

from __future__ import annotations

import ast
import re
from collections import Counter
from dataclasses import replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_rows as rows
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Door, Opens, Reason
from breaksec.doors._python_gate import (
    CERTAIN,
    LOGIN,
    OPEN,
    Gate,
    because,
    both,
    either,
    least,
    loosen,
    unsure,
)
from breaksec.doors._python_reader import Env, Reader, Reading, Story
from breaksec.doors._python_ties import is_loose

_LOGIN = re.compile(
    r"^(fresh_|async_)?login_required$|^(jwt|auth|token|session)_required$|^requires_auth$"
    r"|^authenticated$|^require_login$"
)
_CERTAIN = re.compile(
    r"^(staff_member|superuser|admin|permissions?|roles?|groups?)_(required|accepted)$"
)
_NOTHING = re.compile(
    r"(?i)^require_(get|post|safe|http_methods)$|^api_view$|^(permission|authentication)_classes$"
    r"|not_required|exempt|csrf|cache|limit"
    r"|throttle|cors|cross_origin|transaction|atomic|wraps"
)
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


class Checks:
    def __init__(self, reader: Reader) -> None:
        self.reader, self.app = reader, reader.app
        self.keeps_name: dict[int, set[str]] = {}  # see filled()

    def decorator(
        self,
        path: str,
        node: ast.expr,
        env: Env,
        depth: int = 0,
        page: tuple[dict, dict] = ({}, {}),
    ) -> Gate:
        """What does @login_required prove? The code of the app's own decorators is read.
        `page`: what the parameters of the page hold, and what is doubtful about them."""
        last = w.last(node)
        args = node.args if isinstance(node, ast.Call) else []
        if last == "method_decorator" and args:  # Django: for a class
            each = getattr(args[0], "elts", [args[0]])
            return both(*(self.decorator(path, d, env, depth + 1) for d in each))
        if last == "user_passes_test" and args:
            return self.test(path, args[0], env)
        found = self.app.find(path, t.dotted(node)) if depth < 4 else None
        if found and isinstance(found[1], t.Function):
            made = node if isinstance(node, ast.Call) else None
            full = self.filled(path, found[1], made) if made else frozenset()
            gate = self.own_decorator(*found, env, depth, page, full)
            return LOGIN if gate.opens is CERTAIN.opens and w.only_ordinary(node) else gate
        if found and isinstance(found[1], ast.Call | ast.Name | ast.Attribute):
            return self.decorator(*found, env, depth + 1)  # staff_only = user_passes_test(..)
        if _NOTHING.search(last) or not w.CHECK_NAME.search(last):
            return OPEN
        if self.app.missing(path, t.dotted(node)):
            return unsure(Reason.MISSING, path, node, last)  # a check of this app
        if _LOGIN.match(last):
            options = {k.arg: k.value for k in getattr(node, "keywords", [])}
            if "optional" in options:  # @jwt_required(optional=True)
                return OPEN
            role = "role" in options and not w.only_ordinary(node)
            return self.reader.with_login(CERTAIN if role else LOGIN)
        if _CERTAIN.match(last) and not w.only_ordinary(node):
            return self.reader.with_login(CERTAIN)
        return unsure(Reason.CHECK, path, node, last)

    def own_decorator(
        self,
        path: str,
        function: t.Function,
        env: Env,
        depth: int,
        page: tuple[dict, dict],
        full: frozenset[str],
    ) -> Gate:
        """It gets the page as its first argument. What is proven where it calls the page?"""
        reached, wrappers = [], set()  # a wrapper takes the page's own arguments, and no page
        for outer in [n for n in ast.walk(function) if isinstance(n, t.Function)][:20]:
            if id(outer) in wrappers:
                continue
            for view in t.view_arguments(outer)[:1]:
                for n in outer.body:
                    if isinstance(n, t.Function):
                        kinds, doubts = (_handed_on(n, given) for given in page)
                        story = self.reader.read(path, n, kinds, env, view, 0, full, doubts)
                        reached += story.reached
                        if story.reached:
                            wrappers.add(id(n))
                    elif isinstance(n, ast.Return) and isinstance(n.value, ast.Call):
                        if view in t.names(n.value):  # return login_required(view)
                            reached.append(self.decorator(path, n.value.func, env, depth + 1))
        gate = either(reached)
        # It is named like a check and it asks something, but we did not understand what.
        asks = any(isinstance(n, ast.If | ast.IfExp | ast.Raise) for n in ast.walk(function))
        doubt = gate == OPEN and w.CHECK_NAME.search(function.name) and (asks or not reached)
        if doubt:
            return unsure(Reason.CHECK, path, function, function.name)
        return because(gate, Reason.ROLES, path, function.lineno, function.name)

    def filled(
        self, path: str, factory: t.Function, call: ast.Call, before: str = ""
    ) -> frozenset[str]:
        """The names of the lists that surely have something in them, if this check is made with
        require("close") or require(["close"]). A list that can change later doesn't count."""
        given = factory.args
        named = [a.arg for a in (*given.posonlyargs, *given.args) if a.arg != "self"]
        first, extra = call.args[: len(named)], call.args[len(named) :]
        if any(isinstance(a, ast.Starred) for a in first):
            return frozenset()  # we can't count what a *list gives
        pairs = [*zip(named, first, strict=False), *((k.arg, k.value) for k in call.keywords)]
        full = {name for name, value in pairs if name and rows.filled(self.app, path, value)}
        if given.vararg and any(not isinstance(a, ast.Starred) for a in extra):
            full.add(given.vararg.arg)
        if id(factory) not in self.keeps_name:  # each once: many routes use the same one
            nodes = list(ast.walk(factory))
            set_again = {n.id for n in nodes if isinstance(n, ast.Name) and _is_set(n)}
            names = Counter(n.arg for n in nodes if isinstance(n, ast.arg))
            again = {name for name, count in names.items() if count > 1}
            self.keeps_name[id(factory)] = set(names) - set_again - again
        full &= self.keeps_name[id(factory)]
        if not before:
            return frozenset(full)
        # A class keeps it: def __init__(self, needed): self.needed = needed
        return frozenset(
            t.dotted(n.targets[0])
            for n in t.walk(factory)
            if isinstance(n, ast.Assign)
            and t.dotted(n.targets[0]).startswith(before)
            and isinstance(rows.unwrapped(n.value), ast.Name)
            and rows.unwrapped(n.value).id in full
        )

    def test(self, path: str, node: ast.expr, env: Env) -> Gate:
        """user_passes_test(lambda user: user.is_staff), or with the name of a function"""
        if isinstance(node, ast.Lambda):
            kinds = {a.arg: "visitor" for a in node.args.args}
            gate = Reading(self.reader, path, kinds, env).proves(node.body, True)
        elif (found := self.app.find(path, t.dotted(node))) and isinstance(found[1], t.Function):
            kinds = dict.fromkeys(t.view_arguments(found[1])[:1], "visitor")
            gate = self.reader.read(*found, kinds, env).truthy
        else:
            gate = OPEN
        return gate if gate != OPEN else unsure(Reason.CHECK, path, node, t.dotted(node))

    def hook(self, path: str, function: t.Function, watch: str, env: Env) -> Gate:
        """A middleware: what is proven where it calls the page (`watch`)? Or a function that Flask
        runs before each page: it goes on to the page only if this returns nothing."""
        story = self.reader.read(path, function, {}, env, watch, 1)
        empty = [g for v, g in story.returns if getattr(v, "value", v) is None]
        doubt = unsure(Reason.CHECK, path, function, function.name)
        gate = either(story.reached if watch else empty) if watch or empty else doubt
        if gate == doubt and not self.reader.refuses(path, t.walk(function)):
            return OPEN  # it only treats some addresses in another way, such as their language
        return because(gate, Reason.ROLES, path, function.lineno, function.name)


def _is_set(node: ast.Name) -> bool:
    return not isinstance(node.ctx, ast.Load)


def _handed_on(wrapper: t.Function, page: dict) -> dict:
    """def wrapper(*args, **kwargs) gets what the page gets: kwargs["user"] is the page's `user`."""
    names = {a.arg for a in (*wrapper.args.args, *wrapper.args.kwonlyargs)}
    rest = wrapper.args.kwarg
    found = {name: kind for name, kind in page.items() if name in names}
    others = {f"{rest.arg}[{n}]": k for n, k in page.items() if n not in names} if rest else {}
    return found | others


def make_door(
    env: Env,
    url: str,
    page: bool,
    gate: Gate,
    story: Story,
    place: tuple[str, int],
    more: tuple = (),
) -> Door:
    """The door, from the checks around it and from what its code does."""
    method, acts = env.method, [*story.acts, *more]
    acts = [a for a in acts if not a.log] or acts
    seen = answers(story)
    if method == "GET" and any(a.does is Does.READS for a in acts):
        # Everyone sees this page, and an admin also gets a button to delete: it is open to all.
        acts = [a for a in acts if a.does is Does.READS or both(seen, a.gate) == seen]
    worst = max((a.does for a in acts), key=list(Does).index, default=Does.SHOWS)
    main = [a for a in acts if a.does is worst]
    inside = either(a.gate for a in main) if worst in (Does.CHANGES, Does.DELETES) else seen
    writes = worst in (Does.CHANGES, Does.DELETES)
    things = [a for a in main if not a.looks_up]
    # What is proven where each thing is changed, or for a page: where the answer is given
    proven = [(a.gate, [a]) for a in things] if writes and things else [(inside, things)]
    if any(is_loose(both(gate, g), acts, story, writes) for g, acts in proven):
        gate, inside, main = loosen(gate), loosen(inside), things
    personal = gate.personal or inside.personal or any(a.personal or a.gate.personal for a in main)
    gate = both(gate, because(inside, Reason.ROLES, *place))
    if gate.opens is OPEN.opens and w.URL_CODE.search(url):
        # An invitation: only for people who have the link
        gate = because(Gate(Opens.UNSURE), Reason.LINK, *place)
    name, kind = (url, "page") if page and method == "GET" else (f"{method} {url}", "address")
    return door_of(gate, name, kind, worst, place, personal)


def door_of(
    gate: Gate, name: str, kind: str, does: Does, place: tuple[str, int], personal: bool = False
) -> Door:
    """If it is not sure who can open the door, then also what BREAK does know, and why it stops."""
    if gate.opens is not Opens.UNSURE:
        return Door(name, kind, gate.opens, does, *place, personal)
    gate = because(gate, Reason.CHECK, *place)
    otherwise = least(gate.otherwise) if gate.otherwise else None
    return Door(name, kind, gate.opens, does, *place, personal, least(gate), gate.why, otherwise)


def answers(story: Story) -> Gate:
    """What is proven where the page gives its answer? Sending somebody away is no answer."""
    good = [(v, g) for v, g in story.returns if v is not None and not w.sends_away(v)]
    return either(g for _, g in good or story.returns)


def plain_name(name: str) -> str:
    """A name from the repo, for a warning. AI tools read that too, so it can't be a sentence."""
    name = re.sub(r"[^\w.]", "", name)[:60]
    sentence = any(len(_WORD.findall(part)) > 6 for part in name.split("."))
    return "another package" if sentence or not name else name


def share_personal(doors: list[Door]) -> list[Door]:
    """GET shows a form, POST stores it as the visitor's own: then GET is no staff page either."""
    own = any(d.personal for d in doors if d.does in (Does.CHANGES, Does.DELETES))
    return [replace(d, personal=True) if own and d.does is Does.READS else d for d in doors]
