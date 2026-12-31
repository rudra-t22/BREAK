"""Is the signature of a sign-in token checked? Without that check, anyone can write their own."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t

_DECODES = re.compile(r"(^|\.)jwt\.decode$")
# python-jose and PyJWT: these say in their name that they check nothing.
_UNVERIFIED = re.compile(r"(^|\.)get_unverified_(claims|header|headers)$")
_BASE64 = re.compile(
    r"(^|\.)(b64decode|urlsafe_b64decode|decodebytes|b64url_decode|base64url_decode)$"
)
_VERIFIES = re.compile(r"(?i)(?<!un)verif|compare_digest|signature|valid")  # a function's name


def signature_off(call: ast.Call, tree: ast.Module, seen: tuple = ()) -> bool | None:
    """For jwt.decode(..): True if it doesn't check the signature, False if it does, and None if
    we can't read the options. `tree` is the file of the call."""
    old_way = call.args[2:3]  # PyJWT before 2.0: jwt.decode(token, key, False)
    verify = t.keyword(call, "verify") or next(
        (a for a in old_way if isinstance(a, ast.Constant)), None
    )
    off = _off(verify) if verify else False
    if off:
        return True
    options = t.keyword(call, "options")
    given = _options(options, tree, seen) if options else False
    return given if given or off is False else None


def unchecked_reads(function: t.Function, tree: ast.Module) -> list[ast.Call]:
    """The calls in a function that read a token and don't check who signed it."""
    calls = [n for n in t.walk(function) if isinstance(n, ast.Call)]
    found = [c for c in calls if _UNVERIFIED.search(t.dotted(c))]
    found += [c for c in calls if _DECODES.search(t.dotted(c)) and signature_off(c, tree) is True]
    # By hand: a part of "header.payload.signature" is only base64. That is fine if the function
    # checks the signature itself.
    if not any(checks(c, tree) for c in calls):
        parts = _token_parts(function)
        found += [c for c in calls if _BASE64.search(t.dotted(c)) and _from_parts(c, parts)]
    return found


def checks(call: ast.Call, tree: ast.Module) -> bool:
    """Could this call check the signature of a token?"""
    if _DECODES.search(t.dotted(call)):
        return signature_off(call, tree) is not True
    return bool(_VERIFIES.search(t.dotted(call).split(".")[-1]))


def _from_parts(node: ast.AST, parts: set[str]) -> bool:
    """Is this made of a piece of x.split(".")?"""
    for n in ast.walk(node):
        if isinstance(n, ast.Name) and n.id in parts:
            return True
        if isinstance(n, ast.Call) and t.dotted(n).endswith(("split", "rsplit")):
            if n.args and t.text_of(n.args[0]) == ".":
                return True
    return False


def _token_parts(function: t.Function) -> set[str]:
    """The variables that hold such a piece, also after `part += "=="`."""
    parts: set[str] = set()
    for names, value in t.assignments(function):
        if _from_parts(value, parts):
            parts.update(names)
    return parts


def _off(value: ast.expr) -> bool | None:
    """The value of verify_signature: False switches the check off."""
    return not value.value if isinstance(value, ast.Constant) else None


def _options(node: ast.expr, tree: ast.Module, seen: tuple) -> bool | None:
    """The same answers, for {"verify_signature": False}, dict(..), or a variable with these."""
    if isinstance(node, ast.Constant):
        return False if node.value is None else None
    if isinstance(node, ast.Dict):
        pairs = zip(node.keys, node.values, strict=True)
    elif isinstance(node, ast.Call) and t.dotted(node) == "dict":
        pairs = [(ast.Constant(k.arg) if k.arg else None, k.value) for k in node.keywords]
    elif isinstance(node, ast.Name) and node.id not in seen and len(seen) < 4:
        return _variable(node.id, tree, (*seen, node.id))
    else:
        return None
    found: bool | None = False
    for key, value in pairs:  # a later entry replaces an earlier one
        if key is None:  # {**defaults, ..}
            found = _options(value, tree, seen)
        elif t.text_of(key) == "verify_signature":
            found = _off(value)
    return found


def _variable(name: str, tree: ast.Module, seen: tuple) -> bool | None:
    """All that this file puts into the variable. One "off" is enough. Each name is worked out
    once, so that a hostile file with many calls stays quick."""
    if not hasattr(tree, "options"):
        tree.options = _put_into(tree), {}
    values, known = tree.options
    if name not in known:
        known[name] = None  # for variables that hold each other
        found = [
            _off(value) if is_entry else _options(value, tree, seen)
            for is_entry, value in values.get(name, [])[:50]
        ]
        off = True in found
        known[name] = True if off else None if None in found or not found else False
    return known[name]


def _put_into(tree: ast.Module) -> dict[str, list[tuple[bool, ast.expr]]]:
    """name -> (is it one entry, the value) for `name = ..` and `name["verify_signature"] = ..`"""
    found: dict[str, list[tuple[bool, ast.expr]]] = {}
    for node in t.everything(tree):
        if not isinstance(node, ast.Assign | ast.AnnAssign) or not node.value:
            continue
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            if isinstance(target, ast.Name):
                found.setdefault(target.id, []).append((False, node.value))
            elif isinstance(target, ast.Subscript) and t.text_of(target.slice) == (
                "verify_signature"
            ):
                found.setdefault(t.dotted(target.value), []).append((True, node.value))
    return found
