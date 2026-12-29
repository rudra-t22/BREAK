"""Threat 9: a guessable code that a helper function makes and another line stores.

The Semgrep rule needs a name such as reset_token next to random.randint(). Here the helper is
called short_code(), and only the model that uses it shows that the code protects something.
"""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Repo

_RANDOM = re.compile(
    r"^random\.(randint|randrange|random|choices?|sample|getrandbits)$|^(uuid\.)?uuid1$"
)
_CODE = re.compile(r"(?i)^(\w{0,40}_)?(code|key|pin|token|password|otp|secret)$")
# Names that the Semgrep rule already knows. It reports these, so this check must not.
_KNOWN = re.compile(
    r"(?i)^(\w{0,60}(password|passcode|otp|token|api_?key|secret_?key)"
    r"|(\w{0,40}_)?(login|auth|access|verification|reset|recovery"
    r"|backup|invite|security)_?codes?|((new|user|temp|random)_)?(code|pin))$"
)
# A code on one of these lets somebody in, or is worth money.
_OPENS = re.compile(
    r"(?i)invit|login|sign_?in|reset|verif|voucher|coupon|gift|token|session|api_?key|access|otp"
    r"|password|magic|recover|activation|member_?ship"
)


def _guessable(tree: ast.Module) -> dict[str, int]:
    """Functions of this file that return something made with `random` -> the line of that."""
    found = {}
    for function in t.functions(tree):
        nodes = t.walk(function)
        kept = {n for names, _ in t.assignments(function) for n in names}
        if any(map(_KNOWN.match, kept | {function.name})):
            continue
        made = [
            n.lineno for n in nodes if isinstance(n, ast.Call) and _RANDOM.match(t.dotted(n.func))
        ]
        if made and any(isinstance(n, ast.Return) and n.value for n in nodes):
            found[function.name] = made[0]
    return found


def _stored(tree: ast.Module):
    """(where it is kept, field, value): Invite + code + make_code, for a default or a value."""
    for node in t.everything(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, ast.Assign | ast.AnnAssign) and isinstance(
                    item.value, ast.Call
                ):
                    target = item.targets[0] if isinstance(item, ast.Assign) else item.target
                    for name in ("default", "default_factory"):
                        if value := t.keyword(item.value, name):
                            yield node.name, t.last_name(target), value
        elif isinstance(node, ast.Call):  # Invite(code=make_code())
            for k in node.keywords:
                if k.arg and isinstance(k.value, ast.Call):
                    yield t.dotted(node.func), k.arg, k.value
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            for target in node.targets:  # invite.code = make_code()
                if isinstance(target, ast.Attribute):
                    yield t.dotted(target.value), target.attr, node.value


def check(repo: Repo) -> list[Finding]:
    makers = {}  # function -> (file, line)
    for path, _, tree in t.trees(repo, re.compile("random|uuid1")):
        makers |= {name: (path, line) for name, line in _guessable(tree).items()}
    if not makers:
        return []
    places = set()
    for _, _, tree in t.trees(repo, re.compile("(?i)code|key|pin|token|password|otp|secret")):
        for holder, field, value in _stored(tree):
            maker = makers.get(t.dotted(value).split(".")[-1])
            if maker and _CODE.match(field) and _OPENS.search(f"{holder} {field}"):
                places.add(maker)
    return [
        t.finding(
            "t09.python-guessable-code", path, line,
            "This code lets somebody in or is worth money, but it comes from Python's random "
            "module. An attacker can guess it.",
            "Use the secrets module: secrets.token_urlsafe(16). If people must type the code, "
            "keep it short-lived and limit the wrong guesses.",
            "CWE-338: Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
            "A07:2025 Authentication Failures",
        )
        for path, line in sorted(places)
    ]  # fmt: skip
