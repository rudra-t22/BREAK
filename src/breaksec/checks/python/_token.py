"""Is the signature of a sign-in token checked? Without that check, anyone can write their own."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t

_DECODES = re.compile(r"(^|\.)jwt\.decode$")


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


def unchecked(call: ast.Call, tree: ast.Module) -> bool:
    """Does this call read a token and not check who signed it?"""
    return bool(_DECODES.search(t.dotted(call))) and signature_off(call, tree) is True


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
