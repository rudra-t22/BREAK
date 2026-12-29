"""Does a piece of server code refuse people who are not allowed? Used by threats 1, 2 and 8.

Looks at `if (<something about the visitor>) <return, throw or redirect>`, at pages that choose
what to show, and at calls to helpers. A helper from this repo is read too, so it may have any
name. One from a package can only be judged by its name.
"""

from __future__ import annotations

import re
from enum import IntEnum

from breaksec.checks.auth._app_kind import SERVER_CODE
from breaksec.checks.auth._t01_code import find_declaration, parse
from breaksec.checks.auth._t01_request import Request
from breaksec.models import Repo


class Level(IntEnum):
    """What a check proves. A higher level wins over a lower one."""

    NONE = 0
    UNCLEAR = 1  # there is something, but we can't tell whether it works
    SIGNED_IN = 2  # any account will do
    FAKEABLE = 3  # it asks for an admin, but believes what the visitor says
    ADMIN = 4  # also for a guard from a package, which we can't read


# --- Words in a condition ---
_PATHS = re.compile(  # they contain "admin", but say nothing about the visitor
    r"[\"'`]/[^\"'`\n]{0,200}[\"'`]|\b\w{0,30}(?:Route|Path|Page|Url|URL)s?\b"
    r"|!\s?process\.env\.\w+"  # "this setting is missing"
)
_SECRET = re.compile(  # compared with a secret that only the server knows
    r"[!=]==?\s?[`\"\w ${]{0,20}process\.env\.(?!NODE_ENV)|process\.env\.(?!NODE_ENV)\w+!?\s?[!=]=="
)
_ADMIN_WORD = re.compile(
    r"(?i:admin|permission|superuser|is_?staff|is_?owner|moderator)"
    r"|(?i:\ballow(?:ed)?_?(?:emails?|users?|ids?)\b)|\bcan[A-Z]|\bhas\(\{"
    r"|\.(?:user_?)?[rR]oles?\b|\b[rR]ole\s?[!=]==?|\.email\s?[!=]==?"
    r"|\.get\(\s?[\"'](?:user_?)?[rR]oles?[\"']|\[[\"'](?:user_?)?[rR]oles?[\"']\]"
)
# Apps have their own words for staff: `!me.isVet`, `me.baker !== true`, `me.kind !== "ranger"`.
# Each asks for more than a login, so it counts if `me` is the signed-in visitor...
_SPECIAL = re.compile(
    r"[?!]?\.((?:is|has|can)(?:_|(?=[A-Z]))\w{1,40})\b(?!\s?[?!]?\.|\()"
    r"|[?!]?\.(\w{1,40})\s?[!=]==?\s?(?:true|false)\b"
    r"|[?!]?\.((?:\w{1,20}_?)?(?:[kK]ind|[tT]ype|[gG]roup|[pP]osition|[rR]ank))\s?[!=]==?\s?[\"'`]"
)
# ...unless everybody can get there: is_active, isVerified, hasPaid, account_type.
_FOR_EVERYONE = re.compile(
    r"(?i)active|verif|confirm|logged|signed|auth|anonym|valid|enabled|disabled|member|paid|plan"
    r"|subscri|premium|_?pro$|onboard|complete|expired|banned|blocked|suspend|delet|loading|empty"
    r"|error|success|ok$|accept|agree|token|grant|provider|content|file|mime|event|media"
)
# The database compares the role: .eq("role", "agent"), where: { role: "agent" }, role = 'agent'
_ROLE_FILTER = re.compile(
    r"\.(?:eq|in|where)\(\s*[\"'](?:user_?)?role[\"']\s*,"
    r"|\bwhere\b[^;]{0,200}\b(?:user_?)?role[\"]?\s?(?::|=|\bin\b)\s?[(\[]?\s?[\"'{]"
)
# `const ok = user.role === "admin"` or `const s = await getAdminSession()`
_COMPARES = re.compile(r"[!=]==|\.includes\(|\bhas\(|\b(?!create)\w{0,30}Admin\w{0,30}\(")
_SIGN_IN = re.compile(
    r"\bauth\.getUser\s?\(|\bgetUser\(\s?\)"
    r"|\b(?:getSession|getServerSession|currentUser|getCurrentUser|getToken|getClaims"
    r"|getAuth|jwtVerify|verifyIdToken|validateRequest|validateSession|auth)\s?\("
    r"|\breq(?:uest)?\.auth\b"
)
# What a visitor could claim: get("role") === "admin", get("isAdmin") === "true"
_CLAIM = re.compile(r"(?i)admin|role|permission|staff|[\"'](?:true|yes|1)[\"']")
_ADMIN_COOKIE = re.compile(  # `if (!isAdmin)`, where isAdmin is such a value
    r"(?i)(?:cookie|header|storage|metadata)[^;\n]{0,60}\b(?:is_?)?(?:admin|staff)\b"
)
_LOGIN_VALUE = re.compile(r"(?i)cookie|session|token|passw|secret")
_USER_ID_COOKIE = re.compile(r"(?i)cookie[^;\n]{0,60}[\"'](?:user[_-]?id|uid|user|email)[\"']")

# --- What happens next ---
_REFUSES = re.compile(
    r"\b(?:return|throw|redirect|permanentRedirect|notFound|forbidden|unauthorized)\b"
    r"|\.(?:status|redirect)\(|\brouter\.(?:push|replace)\("
    r"|(?<![\w.])next\(\s?\)|\.sendStatus\("  # Express: if (isAdmin) next(); else refuse
)
_BAD_INPUT = re.compile(r"\b(?:400|405|409|415|422)\b")  # refuses a value, not a person
_FORBIDDEN = re.compile(r"(?i)\b403\b|\bforbidden\b")
_NOT_SIGNED_IN = re.compile(r"(?i)\b401\b|\bunauthori[sz]ed\b")

# --- Calls that stop the visitor by themselves ---
_GUARD_NAME = re.compile(
    r"(?:require|ensure|assert|check|verify|enforce|authorize|guard|protect|restrict|only|with)"
    r"\w{0,30}(?:Admin|Role|Permission|Access|Staff|Owner)"
    r"|(?:require|ensure|with|protect|enforce|assert|verify)"
    r"(?:Auth|User|Session|Login|SignedIn|LoggedIn)"
)
# Firebase, JWT libraries: these only show who the visitor is.
_WHO_NAME = re.compile(r"verify(?:SessionCookie|IdToken|Session|Token|Jwt|JWT)$")
_ADMIN_WRAPPER = re.compile(
    r"\badmin(?:Only|Action|ActionClient|Procedure|Route|Guard)\b\s?[.(]"
    r"|\bprotect\((?!\s?\))"  # Clerk's auth.protect({ role })
)
_SIGN_IN_WRAPPER = re.compile(r"\bprotect\(\s?\)|\bauth\s+as\s+(?:middleware|proxy)\b")

# `await isAdmin();` asks yes or no and throws the answer away, so it protects nothing.
# A helper such as requireAdmin() redirects or throws, so it counts however it is called.
_IGNORED = re.compile(
    r"(?:[;{}]|\)[ \t]*\n)\s*(?:await\s+)?((?:is|has|can)[A-Z_]\w{0,80})\s?\([^()]{0,200}\)"
    r"(?=[ \t]*(?:;|\n(?!\s*[&|?.=!])))"
)

# --- Where conditions are ---
_IF = re.compile(r"\bif\s?(?=\()")
# `return isAdmin ? <Panel /> : ...`, also as the first thing inside the page's outer tags.
_CHOOSES = re.compile(
    r"\breturn\s*+(?:\(\s*+)?(?:<[^<>{}]{0,200}>\s*+){0,3}\{?((?:[^;{}<>\n?]|\?\.){1,200})\?(?![.?])"
)
# A helper may only answer yes or no, and so does next-auth's `authorized` callback.
_ANSWERS = re.compile(r"(?:\breturn\s|=>\s(?!\{))((?:(?!=>)[^;{}\n]){1,300}==[^;{}\n]{1,200})")
_AUTHORIZED = re.compile(r"\bauthorized\s?[:(][^;]{0,100}?(?:=>|return)([^;\n]{0,300})")
_PART = re.compile(r"(?:[^&|]|&(?!&)|\|(?!\|))+")
_CALL = re.compile(r"\b([A-Za-z_]\w{0,80})\s?(?=\()|<([A-Z]\w{0,80})")
_NAME = re.compile(r"(?<![\w.])[a-z_]\w{0,80}")
# TanStack Start: createServerFn().middleware([requireAdmin]) and server: { middleware: [...] }
_MIDDLEWARE = re.compile(r"\bmiddleware\s?[:(]\s?\[([^\[\]]{0,500})\]")
_KEYWORDS = {"await", "typeof", "undefined", "null", "true", "false"}


class Access:
    """Answers `level` for one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self._known: dict[tuple[str, int], Level] = {}

    def level(self, path: str, start: int, end: int, depth: int = 0) -> Level:
        """The strictest check in this part of a file. `depth` counts helpers in helpers."""
        key = (path, start)
        if key not in self._known:
            self._known[key] = Level.NONE  # in case two helpers call each other
            self._known[key] = self._level(path, start, end, depth)
        return self._known[key]

    def _level(self, path: str, start: int, end: int, depth: int) -> Level:
        source = parse(self.repo.files[path])
        text = _PATHS.sub(" ", source.code[start:end])
        if _ADMIN_WRAPPER.search(text):
            return Level.ADMIN
        found = Level.SIGNED_IN if _SIGN_IN_WRAPPER.search(text) else Level.NONE
        ignored = {m.start(1) for m in _IGNORED.finditer(source.bare, start, end)}
        calls = _CALL.finditer(source.bare, start, end)
        for name in sorted({m[1] or m[2] for m in calls if m.start() not in ignored}):
            found = max(found, self.helper(path, start, name, depth))
        if SERVER_CODE.search(source.bare, start, end):
            for used in _MIDDLEWARE.finditer(source.bare, start, end):
                for name in _NAME.findall(used[1]):
                    found = max(found, self.helper(path, start, name, depth))
        judge = _Judge(self, path, start, end, depth)
        for pattern in (_CHOOSES, _AUTHORIZED, *([_ANSWERS] if depth else [])):
            for match in pattern.finditer(source.code, start, end):
                found = max(found, judge.condition(match.start(1), match.end(1)))
        for match in _IF.finditer(source.bare, start, end):
            found = max(found, judge.if_statement(match.end()))
        return found

    def helper(self, path: str, start: int, name: str, depth: int) -> Level:
        """Judge a function or component by its code, or else by its name."""
        level = Level.NONE
        helper = find_declaration(self.repo, path, name) if depth < 5 else None
        if helper:
            file, piece = helper
            if (file, piece.start) == (path, start):
                return level  # its own name
            if not parse(self.repo.files[file]).is_client:
                level = self.level(file, piece.start, piece.end, depth + 1)
        if level is Level.NONE and _WHO_NAME.match(name):
            return Level.SIGNED_IN
        return Level.ADMIN if level is Level.NONE and _GUARD_NAME.match(name) else level


class _Judge:
    """Judges the conditions in one function."""

    def __init__(self, access: Access, path: str, start: int, end: int, depth: int) -> None:
        self.access, self.path, self.start, self.depth = access, path, start, depth
        self.source = parse(access.repo.files[path])
        self.request = Request(self.source, start, end, fakeable=True)
        self.known: dict[int, Level] = {}

    def if_statement(self, opener: int) -> Level:
        source, closer = self.source, self.source.pairs.get(opener)
        if closer is None:
            return Level.NONE
        body = closer + 1
        while source.bare[body : body + 1].isspace():
            body += 1
        after = source.code[body : min(source.pairs.get(body, body), body + 1000)]
        after = after or source.code[body : source.statement_end(body)]
        if not _REFUSES.search(after) or _BAD_INPUT.search(after):
            return Level.NONE
        level = self.condition(opener + 1, min(closer, opener + 1000))
        # The answer can also show what an unknown condition was about.
        if level is Level.NONE and _FORBIDDEN.search(after):
            names = [m.start() for m in _NAME.finditer(source.bare, opener, closer)]
            return level if all(map(self.request.follows, names)) else Level.ADMIN
        return max(level, Level.SIGNED_IN) if _NOT_SIGNED_IN.search(after) else level

    def condition(self, start: int, end: int, steps: int = 0) -> Level:
        """Judge each part of `a && b || c`. `steps` counts the variables we went through."""
        if start not in self.known:
            self.known[start] = Level.NONE
            parts = _PART.finditer(self.source.code, start, end)
            levels = [self._part(part.start(), part.end(), steps) for part in parts]
            self.known[start] = max(levels, default=Level.NONE)
        return self.known[start]

    def _part(self, start: int, end: int, steps: int) -> Level:
        text = _PATHS.sub(" ", self.source.code[start:end])
        if _SECRET.search(text):
            return Level.ADMIN
        claimed, ours, origins = False, [], text
        for match in _NAME.finditer(self.source.bare, start, end):
            name, at = match[0], self.request.values.get(match[0])
            if self.request.follows(match.start()):
                claimed = True
                origins += self.source.code[at : self.source.statement_end(at, 200)] if at else ""
            elif name not in _KEYWORDS:
                ours.append((name, at))
        if claimed and not ours:  # only compared with text in the code
            says_admin = _CLAIM.search(text) and "==" in text and "passw" not in text.lower()
            if says_admin or _ADMIN_COOKIE.search(origins):
                return Level.FAKEABLE
            return Level.UNCLEAR if _LOGIN_VALUE.search(origins) else Level.NONE
        if claimed and steps and _USER_ID_COOKIE.search(origins):
            return Level.FAKEABLE  # looks up the user whose id is in a plain cookie
        found = Level.NONE
        for name, at in ours if steps < 5 else ():
            if at:
                level = self.condition(at, self.source.statement_end(at), steps + 1)
            else:
                level = self.access.helper(self.path, self.start, name, self.depth)
            found = max(found, level)
        if found is Level.FAKEABLE:
            return found
        if _ADMIN_WORD.search(text) and (not steps or _COMPARES.search(text)):
            return Level.ADMIN
        if steps and _ROLE_FILTER.search(text):
            return Level.ADMIN
        found = max(found, Level.SIGNED_IN if _SIGN_IN.search(text) else Level.NONE)
        if Level.UNCLEAR <= found <= Level.SIGNED_IN and _asks_for_more(text):
            return Level.ADMIN
        return found


def _asks_for_more(text: str) -> bool:
    """Does this condition want a special kind of user, not just any?"""
    names = (next(filter(None, match.groups())) for match in _SPECIAL.finditer(text))
    return any(not _FOR_EVERYONE.search(name) for name in names)
