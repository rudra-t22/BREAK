"""Checks around a door: decorators and hooks. And how a door is put together."""

from __future__ import annotations

import ast
import re
from dataclasses import replace

from breaksec.checks.python import _tree as t
from breaksec.doors import _python_words as w
from breaksec.doors._door import Does, Door
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate, both, either
from breaksec.doors._python_reader import Env, Reader, Story

_LOGIN = re.compile(
    r"^(fresh_|async_)?login_required$|^jwt_required$|^(auth|http_auth|token|auth_token|session)_required$"
    r"|^requires_auth$|^authenticated$|^require_login$"
)
_CERTAIN = re.compile(
    r"^(staff_member|superuser|admin|permission|permissions|roles?|groups?)_(required|accepted)$"
    r"|^roles_required_one$|^require_superuser$|^permission_required_or_403$"
)
_NOTHING = re.compile(
    r"(?i)^require_(get|post|safe|http_methods)$|^api_view$|not_required|exempt|csrf|cache|limit|throttle|cors|cross_origin|frame|gzip|transaction|atomic|wraps|sensitive"
)


class Checks:
    def __init__(self, reader: Reader) -> None:
        self.reader, self.app = reader, reader.app

    def decorator(self, path: str, node: ast.expr, env: Env, depth: int = 0) -> Gate:
        """What does @login_required prove? The code of the app's own decorators is read."""
        name = t.dotted(node)
        last = name.split(".")[-1]
        if last == "method_decorator" and isinstance(node, ast.Call) and node.args:
            given = node.args[0]
            each = given.elts if isinstance(given, ast.List | ast.Tuple) else [given]
            return both(*(self.decorator(path, d, env, depth + 1) for d in each))
        if last == "user_passes_test" and isinstance(node, ast.Call) and node.args:
            return self.test(path, node.args[0], env)
        found = self.app.find(path, name) if depth < 4 else None
        if found and isinstance(found[1], t.Function):
            return self.own_decorator(*found, env, depth)
        if found and isinstance(found[1], ast.Call | ast.Name | ast.Attribute):
            return self.decorator(*found, env, depth + 1)  # staff_only = user_passes_test(..)
        if found or _NOTHING.search(last):
            known = _NOTHING.search(last) or not w.CHECK_NAME.search(last)
            return OPEN if known else UNSURE
        call = node if isinstance(node, ast.Call) else None
        if _LOGIN.match(last):
            optional = call and t.keyword(call, "optional")
            if isinstance(optional, ast.Constant) and optional.value:
                return OPEN
            role = call and (t.keyword(call, "role") or t.keyword(call, "roles"))
            return CERTAIN if role else LOGIN  # HTTPTokenAuth: @auth.login_required(role="admin")
        if _CERTAIN.match(last):
            return CERTAIN
        return UNSURE if w.CHECK_NAME.search(last) and "." not in last else OPEN

    def own_decorator(self, path: str, function: t.Function, env: Env, depth: int) -> Gate:
        """It calls the page that it was given, and we want to know what is proven there."""
        todo, reached, seen = [function], [], 0
        for outer in todo[:20]:
            given = t.view_arguments(outer)[:1]
            for inner in outer.body:
                if not isinstance(inner, t.Function):
                    if isinstance(inner, ast.Return) and isinstance(inner.value, ast.Call):
                        reached += self.returned(path, inner.value, given, env, depth)
                    continue
                todo.append(inner)
                seen += 1
                for name in given:
                    kinds = {}
                    reached += self.reader.read(path, inner, kinds, env, watch=name).reached
        for outer in todo[1:]:  # @needs("admin"): the inner function returns another decorator
            for inner in outer.body:
                if isinstance(inner, t.Function) and inner not in todo:
                    todo.append(inner)
                    for name in t.view_arguments(outer)[:1]:
                        reached += self.reader.read(path, inner, {}, env, watch=name).reached
        gate = either(reached)
        if gate == OPEN and w.CHECK_NAME.search(function.name):
            # It is named like a check. Unless it calls the page in any case, it asks something
            # that we did not understand.
            asks = any(isinstance(n, ast.If | ast.IfExp | ast.Raise) for n in ast.walk(function))
            return UNSURE if asks or not reached else OPEN
        return gate

    def returned(self, path, call: ast.Call, given: list[str], env: Env, depth: int) -> list[Gate]:
        """`return login_required(view)` or `return user_passes_test(is_staff)(view)`"""
        uses = {n.id for a in call.args for n in ast.walk(a) if isinstance(n, ast.Name)}
        return [self.decorator(path, call.func, env, depth + 1)] if uses & set(given) else []

    def test(self, path: str, node: ast.expr, env: Env) -> Gate:
        """user_passes_test(lambda user: user.is_staff), or with the name of a function"""
        if isinstance(node, ast.Lambda):
            made = ast.parse("def test(): pass").body[0]
            made.args, made.body = node.args, [ast.Return(node.body)]
            self.kept = [*getattr(self, "kept", []), made]  # the reader knows it by its place
            path_and_function = (path, made)
        else:
            path_and_function = self.app.find(path, t.dotted(node))
        if not path_and_function or not isinstance(path_and_function[1], t.Function):
            return UNSURE
        names = t.view_arguments(path_and_function[1])[:1]
        story = self.reader.read(*path_and_function, dict.fromkeys(names, "visitor"), env)
        return story.truthy if story.truthy != OPEN else UNSURE

    def hook(self, path: str, function: t.Function, env: Env) -> Gate:
        """before_request: Flask goes on to the page only if this returns nothing."""

        def goes_on(story: Story) -> list[Gate]:
            empty = (
                g
                for v, g in story.returns
                if v is None or (isinstance(v, ast.Constant) and v.value is None)
            )
            return list(empty) or [UNSURE]  # it always answers itself: we don't understand it

        return self._before(path, function, env, "", goes_on)

    def around(self, path: str, function: t.Function, env: Env, watch: str) -> Gate:
        """A middleware: what is proven where it calls the page?"""
        return self._before(path, function, env, watch, lambda story: story.reached)

    def _before(self, path: str, function: t.Function, env: Env, watch: str, ways) -> Gate:
        # First without the address. If there is a way without any check then, it is open for every
        # address, and we don't have to look again for each of them.
        gate = either(ways(self.reader.read(path, function, {}, Env(env.method), watch, 1)))
        if gate == OPEN or gate.opens is CERTAIN.opens:
            return gate
        if gate == UNSURE and not w.refuses(t.walk(function)):
            return OPEN  # it only treats some addresses in another way, such as their language
        return either(ways(self.reader.read(path, function, {}, env, watch, 1)))


def all_acts(stories: list[Story]) -> list:
    return [act for story in stories for act in story.acts]


def make_door(
    name: str,
    kind: str,
    gate: Gate,
    stories: list[Story],
    path: str,
    line: int,
    more: list | None = None,
) -> Door:
    """The door, from the checks around it and from what its code does."""
    acts = [*all_acts(stories), *(more or [])]
    acts = [a for a in acts if not a.minor] or acts
    writes = [a for a in acts if a.does in (Does.CHANGES, Does.DELETES)]
    if writes and stories and (" " not in name or name.startswith("GET ")):
        # Everyone sees this page, and an admin also gets a button to delete: it is open to all.
        seen, reads = either(answers(stories)), [a for a in acts if a.does is Does.READS]
        weaker = either([seen, *(a.gate for a in writes)])
        if reads and seen.opens is weaker.opens is not either(a.gate for a in writes).opens:
            acts = reads
    worst = max((a.does for a in acts), key=list(Does).index, default=Does.SHOWS)
    main = [a for a in acts if a.does is worst]
    if worst in (Does.CHANGES, Does.DELETES):
        inside = either(a.gate for a in main)
        own = any(a.personal for a in acts)
        # A gift card that you know the code of becomes yours.
        old = [a for a in main if not a.new and not (a.by_code and own)]
        if old:  # one row of somebody else is enough
            personal = all(a.personal or a.gate.personal for a in old)
        else:
            personal = any(a.personal or a.gate.personal for a in main)
    else:
        inside = either(answers(stories)) if stories else OPEN
        personal = inside.personal or any(a.personal or a.gate.personal for a in main)
    total = both(gate, inside)
    return Door(name, kind, total.opens, worst, path, line, personal or gate.personal)


def share_personal(doors: list[Door]) -> list[Door]:
    """GET shows a form, POST stores it as the visitor's own: then GET is no staff page either."""
    own = any(d.personal for d in doors if d.does in (Does.CHANGES, Does.DELETES))
    return [replace(d, personal=True) if own and d.does is Does.READS else d for d in doors]


def answers(stories: list[Story]) -> list[Gate]:
    """What is proven where the page gives its answer? Sending somebody away is no answer, and
    a text that is the same for everybody only counts if there is nothing else."""
    returns = [r for story in stories for r in story.returns]
    good = [(v, g) for v, g in returns if v is not None and not w.sends_away(v)]
    telling = [(v, g) for v, g in good if not w.only_words(v)]
    return [g for _, g in (telling or good or returns)]
