"""Threat 3: the secret that signs logins is written in the code.

A server signs a login token or a session cookie with a secret. Whoever knows the secret can
sign one for any user, so also for an admin. Such a secret is any text that somebody made up, so
it has no format that BREAK could recognise (t03_browser_secrets.py looks for those). It is
recognised by where it stands: in a constant such as JWT_SECRET, or in session({ secret }) and
jwt.sign(user, secret).

`process.env.JWT_SECRET || "dev"` is only something to check: it is harmless as long as the
variable is set on the real server. "your-secret-key" counts too: it works like any other
secret, and an attacker tries it first.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from itertools import islice

from breaksec.checks.auth._routes import split
from breaksec.checks.auth._t01_code import Source, is_code, parse
from breaksec.checks.secrets.t03_browser_secrets import secret_provider
from breaksec.models import Finding, Label, Repo

# const JWT_SECRET = ..., and jwtSecret: ... in an object with settings
_NAMED = re.compile(
    r"(?<![\w$.])(?P<name>(?i:(?:jwt|session|cookie|token|auth|access|refresh|app|signing|hmac|nextauth"
    r"|encryption)_?(?:token_?|jwt_?)?(?:secret(?:_?key)?|(?<=jwt_)key|(?<=jwt)key|(?<=signing_)key"
    r"|(?<=signing)key)|secret_?key))(?:\s?:\s?(?:string|Uint8Array))?\s{0,9}[=:](?![=>])\s{0,99}"
)
# const secret = ... says little, so the file must also sign something.
_SECRET = re.compile(
    r"\b(?:const|let|var)\s{1,9}(?i:secret)(?:\s?:\s?\w{1,20})?\s{0,9}=(?![=>])\s{0,99}"
)
_SIGNS = re.compile(
    r"\bjwt\.(?:sign|verify)\(|\bjwtVerify\(|\bSignJWT\(|\bsession\(|\bcreateHmac\("
)
# session({ secret: ... }), app.register(fastifyJwt, { secret: ... }), NextAuth({ secret: ... })
_OPTION = re.compile(r"(?<![\w$.])secrets?\s{0,9}:\s{0,9}\[?\s{0,9}")
_SETS_UP_LOGIN = re.compile(
    r"(?i)(?:session|jwt|nextauth|betterauth|authoptions|cookie)\w{0,20}\s{0,9}"
    r"(?:[(,]|(?::\s?\w{1,40}\s?)?=)[^;]{0,300}\Z"
)
# jwt.sign(user, SECRET), createHmac("sha256", SECRET): the second value. cookieParser(SECRET)
_CALL = re.compile(
    r"\b(?:(?:jwt|jsonwebtoken|JWT)\.(?:sign|verify)|createHmac|(?P<first>cookieParser))(\()"
)
_FROM_ENV = re.compile(
    r"(?:process\.env|import\.meta\.env|env|config)[\w.\[\]\"'!?]{0,80}\s{0,9}(?:\|\||\?\?)\s{0,99}"
)
_ENCODED = re.compile(r"(?:new\s)?(?:TextEncoder\(\)\.encode|Buffer\.from)\(\s{0,99}")
_TEXT = re.compile(r"([\"'`])((?:(?!\1)[^\\\n$]){1,300})\1(?!\s{0,9}[\]+.])")
_VARIABLE_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")  # "JWT_SECRET" names one

MAX_FOUND = 100  # of each form in one file; only matters in hostile files


def _written(source: Source, at: int) -> tuple[int, bool] | None:
    """The secret that is written here: (its place, is it only a fallback?)"""
    code, fallback = source.code, False
    for step in (_ENCODED, _FROM_ENV, _ENCODED):
        found = step.match(code, at)
        if found:
            at, fallback = found.end(), fallback or step is _FROM_ENV
    text = _TEXT.match(code, at)
    if not text or _VARIABLE_NAME.fullmatch(text[2]) or secret_provider(text[2]):
        return None
    return at, fallback


def _places(source: Source) -> Iterator[int]:
    """Where a signing secret belongs."""
    code = source.code
    for match in islice(_NAMED.finditer(code), MAX_FOUND):
        yield match.end()
    if _SIGNS.search(source.bare):
        for match in islice(_SECRET.finditer(code), MAX_FOUND):
            yield match.end()
    for match in islice(_OPTION.finditer(code), MAX_FOUND):
        if _SETS_UP_LOGIN.search(code[max(0, match.start() - 350) : match.start()]):
            yield match.end()
    for match in islice(_CALL.finditer(source.bare), MAX_FOUND):
        parts = split(source, match.start(2))
        wanted = 0 if match["first"] else 1
        if len(parts) > wanted:
            yield parts[wanted][0]


def check(repo: Repo) -> list[Finding]:
    findings: dict[tuple[str, int], Finding] = {}
    for path, text in repo.files.items():
        if not is_code(path) or not re.search(
            r"(?i)secret|jwt|createHmac|_?key|cookieParser", text
        ):
            continue
        source = parse(text)
        for written in filter(None, (_written(source, at) for at in _places(source))):
            line = source.line(written[0])
            findings.setdefault((path, line), _finding(path, line, fallback=written[1]))
    return list(findings.values())


def _finding(path: str, line: int, fallback: bool) -> Finding:
    message = (
        "If the environment variable is missing on your real server, the text in the code signs "
        "the logins, and nothing warns you. Everyone who can read the repo can then sign in as "
        "any user."
        if fallback
        else "The secret that signs logins is written in the code. Everyone who can read the repo "
        "can use it to make a valid login for any user, also for an admin."
    )
    guidance = (
        "Make a new random secret, for example with `openssl rand -base64 32`, because the old one "
        "stays in Git history. Keep it in an environment variable, and stop when it is missing: "
        'if (!process.env.JWT_SECRET) throw new Error("JWT_SECRET is missing"). Everyone has to '
        "sign in again after that."
    )
    return Finding(
        rule_id=f"breaksec.t03.signing-secret-{'fallback' if fallback else 'in-code'}",
        path=path,
        line=line,
        message=message,
        guidance=guidance,
        label=Label.MANUAL_CHECK if fallback else Label.DETECT_ONLY,
        cwe="CWE-798: Use of Hard-coded Credentials",
        owasp="A07:2025 Authentication Failures",
    )
