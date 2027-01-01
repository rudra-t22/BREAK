"""Does a piece of server code refuse people who are not allowed? Used by threats 1, 2 and 8.

Looks at `if (<something about the visitor>) <return, throw or redirect>`, at pages that choose
what to show, and at calls to helpers. A helper from this repo is read too, so it may have any
name. One from a package can only be judged by its name.
"""

from __future__ import annotations

import json
import re
from enum import IntEnum
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._app_kind import SERVER_CODE
from breaksec.checks.auth._t01_code import Source, find_declaration, once_per_repo, parse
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
# The database answers: supabase.rpc("is_admin"), rpc("has_role", { _role: "admin" })
_ASKS_DATABASE = re.compile(
    r"\.rpc\(\s*[\"'](?=(\w+))(?:(?:is|am_?i|check)_?\w{0,20}(?:admin|staff|owner|moderator)"
    r"|(?:has|is|check)_\w{0,20}(?:role|permission)[\"'][^;]{0,200}[\"'](?:\w{1,20}_)?(?:admin|staff|owner|moderator))"
)
# const owners = process.env.OWNER_EMAILS.split(","), email === process.env.ADMIN_EMAIL
_OWN_SETTING = re.compile(
    r"process\.env\.\w{0,30}(?:OWNER|ADMIN|STAFF)\w{0,10}_(?:EMAIL|ID|USER)S?\b"
)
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

# --- Whose row is it? ---
_DB_LOOKUP = re.compile(r"(?i)\.find\w{0,20}\(|\.select\(|\.doc\(|[\"'`]\s{0,99}select\s")
# A lookup by a secret that only its owner has, or the sign-in form's password test
SESSION_KEY = re.compile(r"(?i)session|token")
LOGS_IN = re.compile(r"\bcompare(?:Sync)?\(|\bverifyPassword\(|\bbcrypt\.|\bargon2\.")
_VERIFIED_USER = re.compile(
    r"(?:req|request|ctx|context|event|locals)[?!]?\.(?:auth|user|session)\b"
)

# --- What happens next ---
_REFUSES = re.compile(
    r"\b(?:return|throw|redirect|permanentRedirect|notFound|forbidden|unauthorized)\b"
    r"|\.(?:status|redirect)\(|\brouter\.(?:push|replace)\("
    r"|(?<![\w.])next\(\s?\)|\.sendStatus\("  # Express: if (isAdmin) next(); else refuse
)
_BAD_INPUT = re.compile(r"\b(?:400|405|409|415|422)\b")  # refuses a value, not a person
_FORBIDDEN = re.compile(r"(?i)\b403\b|\bforbidden\b")
_NOT_SIGNED_IN = re.compile(r"(?i)\b401\b|\bunauthori[sz]ed\b")

# --- Does a check really stop the code, and in time? ---
# res.status(403) alone does not stop: the lines after it still run.
_HALTS = re.compile(
    r"\b(?:return|throw|continue|break)\b|\bprocess\.exit\(|\brouter\.(?:push|replace)\("
    r"|(?<![\w.])(?:redirect|permanentRedirect|notFound|forbidden|unauthori[sz]ed|deny|reject|abort)"
    r"\w{0,20}\("
)
# What a `catch` can do to stop whoever called the function. `return` only ends the function.
_THROWN = re.compile(
    r"\bthrow\b|(?<![\w.])(?:redirect|permanentRedirect|notFound|forbidden|unauthori[sz]ed|require"
    r"|assert|ensure|authorize)\w{0,30}\("
)
# These may refuse, or only read a token or count visits
_MAY_THROW = re.compile(r"(?<![\w.])(?:verify|check|validate)\w{0,30}\(|\bjwt\.verify\(")
# Reads what a token says without asking whether it is real
_READS_UNCHECKED = re.compile(r"(?i)decode(?!uri)\w{0,20}\(|\batob\(|\bbase64\b")
_PASSES_ON = re.compile(
    r"\bthrow\b|\bprocess\.exit\(|\bnext\(\s?\w"
    r"|(?<![\w.])(?:redirect|permanentRedirect|notFound|forbidden|unauthorized)\("
)
_KEPT_IN = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=$")
_USES_ANSWER = re.compile(r"(?:[=(:?&|,!+\[<>-]|\b(?:return|yield))$")
# A condition about these may decide whether a check runs: they describe the visit or the visitor
_ABOUT_THE_VISIT = re.compile(
    r"(?i)admin|role|permission|staff|owner|moderator|superuser|method\b|pathname|nexturl"
    r"|\bpath\b|req(?:uest)?\.(?:url|path)\b|route"
)
# `session`, `req.user`, `user !== null`: only asks whether somebody is there
_PRESENT = re.compile(
    r"(?:!!)?\s?\(?\s?([A-Za-z_$][\w$]*(?:\??\.[\w$]+)*)\s?\)?(?:\s?!==?\s?(?:null|undefined))?"
)
_NEGATIVE = re.compile(r"\s*!(?!!)|[^\n]{0,200}?!=")
_ELSE = re.compile(r"[\s;]*else\b\s*")
_SPACE = re.compile(r"[\s;]*")
_CATCH = re.compile(r"\s*(?:catch\b\s*(?:\([^()]*\))?|finally\b)\s*(?=\{)")
_TRY = re.compile(r"\btry\s*(?=\{)")
_BLOCK = re.compile(
    r"(?:\b(?:if|for|while|switch|catch)\s*\(.*\)|\b(?:else|try|finally|catch|do))$"
)
# Changes of data that are not found as database calls
# resetEverything() and boats.removeAll() say what they do; `form.reset()` doesn't count
_REMOVES = re.compile(
    r"(?<![\w.])(?:delete|remove|destroy|wipe|purge)\w{0,30}\(|\.(?:deleteUser|unlink)\("
    r"|(?<![\w.])reset(?:All|Everything|Database|Db)\w{0,20}\("
    r"|\.(?:delete|remove|destroy|wipe|purge|reset)(?:All|Everything)\w{0,20}\("
)
# Before the check these are normal: writing a log, or about the visitor's own session
_OWN_WRITE = re.compile(
    r"\bsession\b|\b(?:req|request|ctx|locals|auth)\.user\b|\buser\.(?:id|email)\b"
)
# A catch that sends an answer itself, or passes the error on
_ANSWERS_ERROR = re.compile(
    r"\.(?:status|code|sendStatus|send|json|end|redirect)\(|\bResponse\b|\bnext\(\s?\w"
)
# const invite = await claim(...); if (!invite) ...: the write is what the check looks at
_STORED_IN = re.compile(
    r"\b(?:const|let)\s+\{?\s*(?:\w+\s*:\s*)?(\w+)[^=;{}]{0,60}\}?\s*=(?![=>])(?:[^;\n]|\n\s*\.){0,300}$"
)
_ONE_TIME = re.compile(r"(?i)token|code|invite|otp|nonce|ticket|voucher|coupon")
_LOG_TABLE = re.compile(
    r"(?i:(?:audit|activity|event|access|admin|api|request|error)?_?logs?)"
    r"|(?i:audit|session|token|attempt|rate_?limit|visit|page_?view|metric|analytic|history)\w*"
    r"|\w*(?:Logs?|Attempts?|Tokens?|Views?)"
)


def _body_end(source: Source, start: int) -> int:
    """Where the braces or the one statement that start here end."""
    if source.bare[start : start + 1] == "{":
        return source.pairs.get(start, start) + 1
    return source.statement_end(start)


def if_end(source: Source, body: int) -> int:
    """Where the whole `if ... else ...` ends. `body` is where the part after `if (...)` starts."""
    end = _body_end(source, body)
    for _ in range(20):
        found = _ELSE.match(source.bare, end)
        if not found:
            break
        at = found.end()
        if source.bare.startswith("if", at):  # else if (...)
            opener = source.bare.find("(", at, at + 10)
            at = source.pairs.get(opener, at) + 1
            at = _SPACE.match(source.bare, at).end()
        end = _body_end(source, at)
    return end


def nothing_follows(source: Source, at: int, end: int) -> bool:
    """Does the function end here, so that no line runs after a refusal?"""
    bare = source.bare
    for _ in range(20):
        at = _SPACE.match(bare, at).end()
        if at >= end or bare[at] == ")":
            return True
        if bare[at] != "}":
            return False
        opener = source.pairs.get(at)
        if opener is None:
            return True
        if not _BLOCK.search(bare[max(opener - 200, 0) : opener].rstrip().rpartition("\n")[2]):
            return True  # the braces of the function itself
        at += 1
        while found := _CATCH.match(bare, at):  # the end of a try
            at = _body_end(source, found.end())
        if _ELSE.match(bare, at):
            at = if_end(source, opener)
    return False


def halts(source: Source, after: str, body: int, end: int) -> bool:
    """Does the code of this `if` keep the rest of the function from running?"""
    return bool(_HALTS.search(after)) or nothing_follows(source, if_end(source, body), end)


@lru_cache(maxsize=8)  # a file is asked about many times
def _tries(bare: str) -> tuple[int, ...]:
    """Where the blocks of the first 500 `try` of a file open."""
    return tuple(m.end() for m in islice(_TRY.finditer(bare), 500))


def swallowed(source: Source, at: int, start: int, end: int) -> bool:
    """Is the check at `at` in a `try` whose `catch` carries on? Then what it throws stops nobody.

    It is fine if nothing follows the `try`, and either the action is in the `try` too (a throw
    skips it), or the `catch` answers the visitor itself.
    """
    rest = source.statement_end(at)  # where the check itself ends
    if source.bare.startswith("if", at):
        opener = source.bare.find("(", at, at + 10)
        rest = if_end(source, _SPACE.match(source.bare, source.pairs.get(opener, at) + 1).end())
    for opener in _tries(source.bare):
        close = source.pairs.get(opener, opener) if start <= opener < at else 0
        caught = _CATCH.match(source.bare, close + 1) if close > at else None
        if not caught or "catch" not in source.bare[caught.start() : caught.end()]:
            continue
        done = _body_end(source, caught.end())
        action = source.bare[rest:close].strip(" \n;})")
        if not _HALTS.search(source.code, caught.end(), done):
            answers = _ANSWERS_ERROR.search(source.code, caught.end(), done)
            if not ((action or answers) and nothing_follows(source, done, end)):
                return True
    return False


def not_awaited(helper: Source, start: int, source: Source, at: int) -> bool:
    """`requireAdmin();` for an async function: the code goes on before the answer is there."""
    if not re.match(r"[^({]{0,150}?\basync\b", helper.bare[start : start + 200]):
        return False
    before = source.bare[max(at - 200, 0) : at].rstrip()
    opener = source.bare.find("(", at, at + 200)
    after = source.bare[source.pairs.get(opener, opener) + 1 :][:20].lstrip()
    if after.startswith(".catch"):
        return True
    if re.search(r"(?:\bawait|\breturn|=>|\byield)[\s(!]*$", before) or after.startswith(".then"):
        return False
    return not re.search(r"\bPromise\.\w+\(\s*\[[^\[\]]*$", before)


def answer_ignored(
    helper: tuple[int, int], other: Source, source: Source, at: int, stop: int
) -> bool:
    """`await requireAdmin();`, where requireAdmin catches its own refusal and only returns.

    A caller that looks at what it returns is fine. One that doesn't goes on after the refusal.
    `other` is the file of the helper, and the function that calls it ends at `stop`.
    """
    before = source.bare[max(at - 200, 0) : at].rstrip().removesuffix("await").rstrip()
    if kept := _KEPT_IN.search(before):  # const admin = await requireAdmin(), and never again
        # `prisma.user` is a table, not the answer in `user`. `...user` is the answer.
        name = re.compile(rf"(?:(?<![\w.])|(?<=\.\.\.)){kept[1]}\b")
        used = name.search(source.code, at, min(stop, at + 20_000))
        if used:
            return False
    elif _USES_ANSWER.search(before):
        return False
    return _catches_own_refusal(other, *helper)


@lru_cache(maxsize=256)  # asked again for every `try` of the helper
def _last_refusal(helper: Source, start: int, end: int) -> int:
    """Where the last `throw` of a helper is. -1 if there is none, or if it can't be trusted."""
    if _READS_UNCHECKED.search(helper.code, start, end):
        return -1  # catch { p = jwt.decode(token) }: a forged token passes `if (!p) throw`
    return max((m.start() for m in _PASSES_ON.finditer(helper.code, start, end)), default=-1)


@lru_cache(maxsize=256)  # a helper is called in many places
def _catches_own_refusal(helper: Source, start: int, end: int) -> bool:
    for opener in _tries(helper.bare):
        close = helper.pairs.get(opener, opener) if start <= opener < end else 0
        caught = _CATCH.match(helper.bare, close + 1) if close else None
        if not caught or "catch" not in helper.bare[caught.start() : caught.end()]:
            continue
        done = _body_end(helper, caught.end())
        if _PASSES_ON.search(helper.code, caught.end(), done):
            continue  # `throw e` or redirect("/login") do stop the caller
        refuses = _THROWN.search(helper.code, opener, close)
        if not refuses and _MAY_THROW.search(helper.code, opener, close):
            # try { p = jwt.verify(t) } catch { p = null }, and then `if (!p) throw` is fine
            goes_on = not _HALTS.search(helper.code, caught.end(), done)
            refuses = not (goes_on and _last_refusal(helper, start, end) >= done)
        if refuses and first_change(helper, opener, close) == close:
            return True
    return False


@lru_cache(maxsize=64)  # asked about many lines of the same function
def _conditional_parts(source: Source, start: int, end: int) -> tuple[tuple[int, int], ...]:
    """The parts of a function that run only if some condition says so."""
    # Imported here: _js_code.py imports this file.
    from breaksec.doors._js_code import elses, ifs

    def halting(span: tuple[int, int]) -> bool:  # its first lines, so hostile files stay quick
        return bool(_HALTS.search(source.code, span[0], min(span[1], span[0] + 1000)))

    others = elses(source, start, end)
    refusing = {condition for condition, _, other in others if halting(other)}
    parts = [
        body for c, body, _ in ifs(source, start, end) if c not in refusing and _says(source, c)
    ]
    parts += [other for c, body, other in others if not halting(body) and _says(source, c)]
    return tuple(parts)


def _says(source: Source, condition: tuple[int, int]) -> bool:
    """Is this condition about something else than who or what is asking?"""
    # Without strings and names of settings: `process.env.REQUIRE_ADMIN` says nothing
    text = re.sub(r"process\.env\.\w+", "", source.bare[condition[0] : condition[1]][:500])
    return not _ABOUT_THE_VISIT.search(text)


def runs_sometimes(source: Source, at: int, start: int, end: int) -> bool:
    """Is the line at `at` behind a condition that says nothing about who or what is asking?

    `if (STRICT) await requireAdmin()`, `else`, `&&`, `? :`. A condition about the method, the
    address or the role is fine, and so is the other half of an `if` that turns people away.
    """
    from breaksec.doors._js_code import choices

    if any(a <= at < b for a, b in _conditional_parts(source, start, end)):
        return True
    return any(_says(source, condition) for condition, _ in choices(source, at, start))


def lets_the_unknown_pass(source: Source, opener: int, start: int, end: int) -> bool:
    """`if (session && session.user.role !== "admin")`: without a session, nobody is refused."""
    from breaksec.doors._js_code import ifs, split_on

    closer = source.pairs.get(opener, opener)
    parts = split_on(source, opener + 1, closer, "&&")
    # `if (user && user.isAdmin) next()` lets in; only `... && role !== "admin"` refuses
    refuses = any(_NEGATIVE.match(source.code, a, b) for a, b in parts)
    for a, b in parts if len(parts) > 1 and refuses else ():
        text = source.code[a:b].strip()
        if "process.env" not in text:
            present = _PRESENT.fullmatch(text)
            if not present or _ABOUT_THE_VISIT.search(present[1]):
                continue
            gone = rf"!\s?{re.escape(present[1])}\b"  # an earlier `if (!session) return`
            if any(
                body[1] <= opener
                and re.search(gone, source.code[slice(*condition)])
                and _HALTS.search(source.code, body[0], min(body[1], body[0] + 1000))
                for condition, body, _ in ifs(source, start, end)
            ):
                continue
        return True
    return False


def first_change(source: Source, start: int, end: int) -> int:
    """Where this code first changes data that is not only the visitor's own. `end` if nowhere."""
    # Imported here: these two import _routes.py, which imports this file.
    from breaksec.checks.auth._t02_database import queries
    from breaksec.checks.auth._t02_sql import sql_queries

    found = [end]
    calls = [*queries(source, start, end), *sql_queries(source, start, end)]
    changes = [q.start for q in calls if q.writes and not _LOG_TABLE.fullmatch(q.table)]
    removes = islice(_REMOVES.finditer(source.bare, start, end), 50)
    changes += [m.start() for m in removes if not source.bare.endswith("function ", 0, m.start())]
    for at in sorted(changes)[:50]:
        own = _OWN_WRITE.search(source.code, at, source.statement_end(at, 300))
        if not own and not _is_checked(source, at):
            found.append(at)
            break
    return min(found)


def _is_checked(source: Source, at: int) -> bool:
    """Does this write use up a one-time token, and does an `if` right after test what it gave?"""
    stored = _STORED_IN.search(source.bare, max(at - 300, 0), at)
    if not stored or not _ONE_TIME.search(
        source.code, stored.start(), source.statement_end(at, 300)
    ):
        return False
    condition = rf"\bif\s?\([^;{{}}]{{0,80}}\b{stored[1]}\b"
    return bool(re.search(condition, source.bare[at : at + 600]))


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
_ANSWERS = re.compile(r"(?:\breturn\s|=>\s++(?!\{))((?:(?!=>)[^;{}\n]){1,300}==[^;{}\n]{1,200})")
_AUTHORIZED = re.compile(r"\bauthorized\s?[:(][^;]{0,100}?(?:=>|return)([^;\n]{0,300})")
_PART = re.compile(r"(?:[^&|]|&(?!&)|\|(?!\|))+")
_CALL = re.compile(r"\b([A-Za-z_]\w{0,80})\s?(?=\()|<([A-Z]\w{0,80})")
_NAME = re.compile(r"(?<![\w.])[a-z_]\w{0,80}")
# TanStack Start: createServerFn().middleware([requireAdmin]) and server: { middleware: [...] }
_MIDDLEWARE = re.compile(r"\bmiddleware\s?[:(]\s?\[([^\[\]]{0,500})\]")
_KEYWORDS = {"await", "typeof", "undefined", "null", "true", "false"}


@once_per_repo
def _packages(repo: Repo) -> tuple[str, ...]:
    """The names of the project's own packages (workspaces of a monorepo)."""
    names = []
    for path, text in repo.files.items():
        if path.endswith("package.json"):
            try:
                names.append(json.loads(text)["name"])
            except (ValueError, KeyError, TypeError, RecursionError):
                pass  # no name to learn here
    return tuple(name for name in names if isinstance(name, str) and name)[:500]


def own_code(repo: Repo, path: str, name: str) -> bool:
    """Is this name imported from the project itself? Then its code, not its name, counts."""
    origin = parse(repo.files[path]).imports.get(name.partition(".")[0], ("", ""))[1]
    if origin.startswith((".", "@/", "~/", "#", "src/")):
        return True
    return any(origin == own or origin.startswith(f"{own}/") for own in _packages(repo))


class Access:
    """Answers `level` for one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo = repo
        self._known: dict[tuple[str, int, frozenset[str]], Level] = {}

    def level(
        self, path: str, start: int, end: int, depth: int = 0, given: frozenset[str] = frozenset()
    ) -> Level:
        """The strictest check in this part of a file. `depth` counts helpers in helpers, and
        `given` names the parameters that receive values from the caller of the app."""
        key = (path, start, given)
        if key not in self._known:
            self._known[key] = Level.NONE  # in case two helpers call each other
            self._known[key] = self._level(path, start, end, depth, given)
        return self._known[key]

    def _level(self, path: str, start: int, end: int, depth: int, given: frozenset[str]) -> Level:
        source = parse(self.repo.files[path])
        text = _PATHS.sub(" ", source.code[start:end])
        if _ADMIN_WRAPPER.search(text):
            return Level.ADMIN
        found = Level.SIGNED_IN if _SIGN_IN_WRAPPER.search(text) else Level.NONE
        ignored = {m.start(1) for m in _IGNORED.finditer(source.bare, start, end)}
        calls = _CALL.finditer(source.bare, start, end)
        changes = first_change(source, start, end)
        by_name: dict[str, list[int]] = {}
        for match in calls:
            if match.start() not in ignored:
                by_name.setdefault(match[1] or match[2], []).append(match.start())
        judge = _Judge(self, path, start, end, depth, given)
        for name in sorted(by_name):
            sent = self.sent_to(judge.request, path, by_name[name][0], name)
            level = self.helper(path, start, name, depth, sent)
            if level > max(found, Level.UNCLEAR):
                if not any(
                    self._counts(path, name, at, start, end, changes) for at in by_name[name][:20]
                ):
                    level = Level.UNCLEAR
            found = max(found, level)
        if SERVER_CODE.search(source.bare, start, end):
            for used in _MIDDLEWARE.finditer(source.bare, start, end):
                for name in _NAME.findall(used[1]):
                    found = max(found, self.helper(path, start, name, depth))
        for pattern in (_CHOOSES, _AUTHORIZED, *([_ANSWERS] if depth else [])):
            for match in pattern.finditer(source.code, start, end):
                found = max(found, judge.condition(match.start(1), match.end(1)))
        for match in _IF.finditer(source.bare, start, end):
            level = judge.if_statement(match.end(), end)
            if level > Level.UNCLEAR:  # asked only then: hostile files have 50,000 ifs
                late = (
                    match.start() > changes
                    or swallowed(source, match.start(), start, end)
                    or runs_sometimes(source, match.start(), start, end)
                    or lets_the_unknown_pass(source, match.end(), start, end)
                )
                level = Level.UNCLEAR if late else level
            found = max(found, level)
        return found

    def _counts(self, path: str, name: str, at: int, start: int, end: int, changes: int) -> bool:
        """Does this call of a check happen in time, and does its refusal reach the caller?"""
        source = parse(self.repo.files[path])
        if at > changes or swallowed(source, at, start, end):
            return False
        if runs_sometimes(source, at, start, end):
            return False
        helper = find_declaration(self.repo, path, name)
        if not helper or source.bare[at] == "<":
            return True
        other = parse(self.repo.files[helper[0]])
        if answer_ignored((helper[1].start, helper[1].end), other, source, at, end):
            return False
        return not not_awaited(other, helper[1].start, source, at)

    def sent_to(self, request: Request, path: str, at: int, name: str) -> frozenset[str]:
        """The parameters of a helper that get a value from the request: isAdmin(body.id)"""
        from breaksec.checks.auth._routes import split  # that file imports this one

        source = parse(self.repo.files[path])
        helper = find_declaration(self.repo, path, name)
        opener = source.bare.find("(", at, at + 100)
        if not helper or opener < 0 or source.bare[at] == "<":
            return frozenset()
        other = parse(self.repo.files[helper[0]])
        first = other.bare.find("(", helper[1].start)
        pairs = zip(split(source, opener), split(other, first), strict=False) if first >= 0 else ()
        sent = [other.code[a:b] for (value, _), (a, b) in pairs if request.follows(value)]
        return frozenset(word for text in sent for word in re.findall(r"^\s*(\w+)", text))

    def helper(
        self, path: str, start: int, name: str, depth: int, given: frozenset[str] = frozenset()
    ) -> Level:
        """Judge a function or component by its code, or else by its name."""
        level = Level.NONE
        helper = find_declaration(self.repo, path, name) if depth < 5 else None
        if helper:
            file, piece = helper
            if (file, piece.start) == (path, start):
                return level  # its own name
            if not parse(self.repo.files[file]).is_client:
                level = self.level(file, piece.start, piece.end, depth + 1, given)
        if level is Level.NONE and not helper and own_code(self.repo, path, name):
            # a guard of this project whose code BREAK can't find: "please check"
            guards = _WHO_NAME.match(name) or _GUARD_NAME.match(name)
            return Level.UNCLEAR if guards else level
        if level is Level.NONE and _WHO_NAME.match(name):
            return Level.SIGNED_IN
        return Level.ADMIN if level is Level.NONE and _GUARD_NAME.match(name) else level


class _Judge:
    """Judges the conditions in one function."""

    def __init__(
        self, access: Access, path: str, start: int, end: int, depth: int, given: frozenset[str]
    ) -> None:
        self.access, self.path, self.start, self.depth = access, path, start, depth
        self.end = end
        self.source = parse(access.repo.files[path])
        self.request = Request(self.source, start, end, fakeable=True, given=given)
        self.known: dict[int, Level] = {}

    def if_statement(self, opener: int, end: int) -> Level:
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
        if level > Level.UNCLEAR and not halts(source, after, body, end):
            return Level.UNCLEAR  # res.status(403) without return: the next lines still run
        # The answer can also show what an unknown condition was about.
        if level is Level.NONE and _FORBIDDEN.search(after):
            from breaksec.doors._js_code import own_text  # that file imports this one

            stop = source.pairs.get(body) or source.statement_end(body)
            if not _FORBIDDEN.search(own_text(source, (body, stop))):
                return level  # an `if` inside refuses, and that one is judged itself
            names = [m.start() for m in _NAME.finditer(source.bare, opener, closer)]
            if all(map(self.request.follows, names)):
                return level
            return Level.ADMIN if halts(source, after, body, end) else Level.UNCLEAR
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
        claimed, ours, origins, at_name = False, [], text, {}
        for match in _NAME.finditer(self.source.bare, start, end):
            name, at = match[0], self.request.values.get(match[0])
            if self.request.follows(match.start()):
                claimed = True
                origins += self.source.code[at : self.source.statement_end(at, 200)] if at else ""
            elif name not in _KEYWORDS:
                ours.append((name, at))
                at_name[name] = match.start()
        if claimed and not ours:  # only compared with text in the code
            says_admin = _CLAIM.search(text) and "==" in text and "passw" not in text.lower()
            if says_admin or _ADMIN_COOKIE.search(origins):
                return Level.FAKEABLE
            return Level.UNCLEAR if _LOGIN_VALUE.search(origins) else Level.NONE
        if claimed and steps and _USER_ID_COOKIE.search(origins):
            return Level.FAKEABLE  # looks up the user whose id is in a plain cookie
        found = Level.NONE
        for name, at in ours if steps < 5 else ():
            if at and _ADMIN_WORD.search(text) and self._chosen_by_caller(at):
                level = Level.FAKEABLE
            elif at and name != "error" and self._asks_database(at):
                level = Level.ADMIN
            elif at and ".includes(" in text and _OWN_SETTING.search(self._statement(at)):
                level = Level.ADMIN
            elif at:
                level = self.condition(at, self.source.statement_end(at), steps + 1)
            else:
                sent = self.access.sent_to(self.request, self.path, at_name[name], name)
                level = self.access.helper(self.path, self.start, name, self.depth, sent)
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

    def _statement(self, at: int) -> str:
        return self.source.code[at : self.source.statement_end(at)]

    def _asks_database(self, at: int) -> bool:
        """supabase.rpc("is_admin"). If its SQL is in the repo, it has to look at the visitor."""
        from breaksec.checks.auth._policies import databases

        asked = _ASKS_DATABASE.search(self._statement(at))
        if not asked:
            return False
        name = asked[1].lower()
        written = [
            rules.functions[name]
            for rules in databases(self.access.repo)
            if name in rules.functions
        ]
        return all(re.search(r"auth\s?\.\s?(?:uid|jwt)|user_?id", text) for text in written)

    def _chosen_by_caller(self, at: int) -> bool:
        """Does the request choose which row of the database is read here?"""
        source, stop = self.source, self.source.statement_end(at, 500)
        text = source.code[at:stop]
        if not _DB_LOOKUP.search(text) or SESSION_KEY.search(text):
            return False
        if LOGS_IN.search(source.code, self.start, self.end):
            return False
        return any(
            self.request.follows(found.start())
            and not source.bare[found.end() :][:3].lstrip().startswith(":")  # a key: { id: ... }
            and not _VERIFIED_USER.match(source.code, found.start())
            for found in _NAME.finditer(source.bare, at, stop)
        )


def _asks_for_more(text: str) -> bool:
    """Does this condition want a special kind of user, not just any?"""
    names = (next(filter(None, match.groups())) for match in _SPECIAL.finditer(text))
    return any(not _FOR_EVERYONE.search(name) for name in names)
