"""Threat 3 in Python files: secret keys written in the code."""

from __future__ import annotations

import ast

from breaksec.checks.python._tree import dotted, everything, finding, text_of, trees
from breaksec.checks.secrets.t03_browser_secrets import secret_provider
from breaksec.models import Finding, Repo

_CWE = "CWE-798: Use of Hard-coded Credentials"
_OWASP = "A07:2025 Authentication Failures"


def _key_in_code(path: str, number: int, provider: str) -> Finding:
    message = (
        f"A secret key or password ({provider}) is written in the code, so everyone who can "
        "read the repo has it."
    )
    guidance = (
        "Replace (rotate) the key at the provider and revoke the old one, because it stays in "
        "Git history. Put the new key in an environment variable or a .env file that Git "
        'ignores, and read it with os.environ["THE_NAME"].'
    )
    return finding("t03.python-secret-key-in-code", path, number, message, guidance, _CWE, _OWASP)


def _is_secret_key(target: ast.expr) -> bool:
    """SECRET_KEY, app.secret_key or app.config["SECRET_KEY"] (also JWT_SECRET_KEY)."""
    name = dotted(target).split(".")[-1]
    if isinstance(target, ast.Subscript):
        name = text_of(target.slice)
    return name.upper().endswith(("SECRET_KEY", "JWT_SECRET"))


def _literal(value: ast.expr) -> str:
    """The text that is written here: "abc", or the "abc" in os.getenv("NAME", "abc")."""
    if isinstance(value, ast.Call) and dotted(value).split(".")[-1] in ("get", "getenv", "config"):
        fallback = value.args[1:2] + [k.value for k in value.keywords if k.arg == "default"]
        return text_of(fallback[0]) if fallback else ""
    if isinstance(value, ast.BoolOp):  # os.getenv("NAME") or "abc"
        return text_of(value.values[-1])
    return text_of(value)


def _secret_key_lines(tree: ast.Module) -> list[int]:
    lines = []
    for node in everything(tree):
        if isinstance(node, ast.Assign):
            pairs = [(t, node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign) and node.value:  # pydantic settings
            pairs = [(node.target, node.value)]
        elif isinstance(node, ast.keyword) and node.arg and node.arg.endswith("SECRET_KEY"):
            pairs = [(ast.Name(node.arg), node.value)]
        else:
            continue
        if any(_is_secret_key(target) and _literal(value) for target, value in pairs):
            lines.append(node.value.lineno)
    return lines


def check(repo: Repo) -> list[Finding]:
    findings = []
    for path, text, tree in trees(repo):
        reported = set()
        for number, line in enumerate(text.split("\n"), start=1):
            if provider := secret_provider(line):
                findings.append(_key_in_code(path, number, provider))
                reported.add(number)
        for number in _secret_key_lines(tree):
            if number not in reported:
                message = (
                    "The app's secret key is written in the code. Whoever reads it can fake "
                    "login cookies or tokens and sign in as any user."
                )
                guidance = (
                    "Make a new one with secrets.token_hex(32), keep it in an environment "
                    'variable and read it with os.environ["SECRET_KEY"], without a fallback '
                    "value in the code."
                )
                findings.append(
                    finding("t03.python-secret-key", path, number, message, guidance, _CWE, _OWASP)
                )
    return findings
