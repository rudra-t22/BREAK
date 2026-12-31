"""Who gets past the checks in a piece of JavaScript?

The rules of `scan` ask "is there a check for an admin?" and stay quiet when in doubt. `doors` tells
the owner who can open something, so in doubt it must say less. That is why it reads conditions
more strictly:

    if (!user) return ...            whoever comes past this line has an account
    if (!user && !token) return ...  ...or a token: the weaker one of the two counts
    if (a !== b || !user) return ... both had to be false, so the stronger one counts
    if (user) redirect("/home")      proves nothing about the people who come past it

`prove(expression, True)` answers: what do we know about the visitor if this expression is true?
Whenever something looks like a check and BREAK can't follow it, the answer is WEAK: "unsure".
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from enum import IntEnum
from itertools import islice

from breaksec.checks.auth._routes import definitions, split
from breaksec.checks.auth._t01_access import (
    _FOR_EVERYONE,
    LOGS_IN,
    SESSION_KEY,
    answer_ignored,
    first_change,
    halts,
    not_awaited,
    own_code,
    swallowed,
)
from breaksec.checks.auth._t01_code import (
    INLINE_ACTION,
    bound_names,
    imported_file,
    is_code,
    parse,
)
from breaksec.checks.auth._t01_middleware import matcher_covers
from breaksec.doors._js_code import (
    Span,
    around,
    before,
    choices,
    elses,
    expression_end,
    ifs,
    own_text,
    split_on,
)
from breaksec.models import Repo


class Pass(IntEnum):
    """What the visitors who come past a check have in common."""

    ANYONE = 0
    WEAK = 1  # there is a check, but BREAK can't tell what it proves
    ACCOUNT = 2
    UNKNOWN = 3  # an account, and then a "forbidden" for somebody
    OWNER = 4  # it is their own order, note...
    CERTAIN = 5  # they have a role, or know a secret of the server
    NOBODY = 6  # nobody can come past this line


Place = tuple[str, int, int]  # (file, start, end)

# --- Where the code gets the visitor from ---
_VISITOR = (
    r"\b(?:req(?:uest)?|ctx|context|c|event|locals)[?!]?\."
    r"(?:user|auth|account|jwt|token|decoded|uid)\w{0,20}"
    r"|\b(?:req(?:uest)?|ctx|context|event)[?!]?\.session[?!]?\.\w{1,30}"
    r"|\bres\.locals\.(?:user|me|account|member|session)\w{0,20}|\bsession\.get\("
    r"|\b(?:c|ctx|context)\.(?:get\(\s?[\"'](?:user|session|auth|jwt|account|uid)|var\.\w)"
)
_LOOKS_UP = re.compile(  # await auth(), supabase.auth.getUser(), and what throws for a wrong token
    r"\bauth\.getUser\s?\(|\bgetUser\(\s?\)|\bisAuthenticated\(\s?\)|\b(?:getServerSession"
    r"|getSession|currentUser|getCurrentUser|getToken|getClaims|getAuth|getServerAuthSession"
    r"|getIronSession|validateRequest|validateSession|(?<!\.)auth)\s?(?:<\w{1,40}>)?\("
)
_VERIFIES = re.compile(
    r"\b(?:jwtVerify|verifyIdToken|verifySessionCookie|verifyToken|unsealData|(?:jwt|jsonwebtoken)"
    r"\.verify|verifyJwt|verifyJWT)\s?\(|(?<![\w.])verify\(\s?\w*(?:[tT]oken|jwt)"
)
_SIGNED = re.compile(  # another company's server signs its messages
    r"\bconstructEvent(?:Async)?\(|\b(?:wh|webhooks?|svix)\w{0,20}\.verify\w{0,20}\("
    r"|\bverify(?:Webhook|Signature|QstashSignature)\w{0,20}\(|\btimingSafeEqual\("
)
_COOKIE = re.compile(
    r"\bcookies?\b[^;\n]{0,60}(?:\.get\(|\.\w)|\bgetCookie\(|\bheaders?\b[^;\n]{0,40}"
    r"(?:\.get\(|\.\w|\[|\()|\bgetRequestHeader\(|\bcookieStore\b|\bBearer\b"
)
_LOGIN_WORD = re.compile(r"(?i)session|token|auth|sid\b|jwt|login|bearer|cookie|\bid\b")
_CLAIMED = re.compile(  # visitors can write anything here
    r"(?i)user_metadata|unsafeMetadata|(?:cookie|header)[^;\n]{0,60}[\"'](?:x-)?(?:user[_-]?(?:id"
    r"|email)|uid|email|role|is_?admin)[\"']|jwt_?Decode|decodeJwt|jwt\.decode|localStorage"
)
_FROM_FORM = re.compile(
    r"\W*(?:await\s+)?(?:req|request|c\.req)\.(?:body|query|data|headers?|params|json)\b"
)
# Apps have their own names: req.member = ..., c.set("sleeper", ...), decorateRequest("maker")
_REMEMBERED = re.compile(
    r"\b(?:req(?:uest)?|res\.locals|ctx|context)\.(\w{1,40})\s?=(?!=)"
    r"|\bc(?:tx|ontext)?\.set\(\s?[\"'](\w{1,40})|\bdecorateRequest\(\s?[\"'](\w{1,40})"
)
_NOT_A_VISITOR = re.compile(
    r"(?i)body|raw|query|params|url|id|log\w*|files?|headers|locals|start|error|session|cookies|db"
)
_GIVEN_NAME = re.compile(
    r"(?i)auth(?:entication)?|session|\w*user(?:id)?|me|member|account|viewer|claims"
)
_NOT_WHO = re.compile(r"(?i)\.(?:\w*name|avatar\w*|image|role|locale|language)\b")

# --- Words in a condition ---
_ROLE = re.compile(
    r"(?i)(?:^|[._\[\"'?!])(?:\w{0,20}_?)?(?:roles?|permissions?|scopes?)(?:$|[\"'\]?!.)\s])"
    r"|\bclaims\.\w|(?<![a-z])(?:is|has)_?(?:super)?(?:admin|staff|moderator|superuser)"
    r"|\.(?:admin|staff|editor|moderator|operator)$"
)
_SPECIAL = re.compile(r"[?!]?\.(?:is|can)(?:_|(?=[A-Z]))\w{1,40}$")  # me.isVet, member.is_keeper
_NOT_SPECIAL = re.compile(
    rf"{_FOR_EVERYONE.pattern}|email|billing|access|workspace|organi[sz]ation|team|password|found|new"
    r"|config|setting|feature|result|ready|allow|availab|support"
)
_EVERYONES_ROLE = re.compile(
    r"(?i)[\"'`](?:user|member|customer|client|buyer|guest|basic|free|reader|student|authenticated"
    r"|visitor|banned|blocked|public|anon|anonymous|pending)[\"'`]"
)
_ROLE_FILTER = re.compile(  # .eq("role", "agent"), db.from("staff")
    r"\.(?:eq|in|where)\(\s*[\"'](?:user_?)?role[\"']\s*,|\b[pP]risma\.(?:staff|admin)\.find"
    r"|(?:from|collection)\(\s*[\"'](?:\w{0,20}_)?(?:staff|admins?|moderators?)[\"']\s*\)"
    r"|\b(?:where|WHERE)\b[^;]{0,200}\b(?:user_?)?role[\"]?\s?(?::|=|\bin\b)\s?[(\[]?\s?[\"'{]"
)
_ENV = re.compile(r"\b(?:process|Deno|import\.meta)\.env\b|\benv\.[A-Z]")
_DEVELOPMENT = re.compile(r"NODE_ENV|VERCEL_ENV|\.env\.(?:DEV|PROD|MODE)\b")
_FROM_CALLER = re.compile(r"(?i)header|query|body|cookie|auth|token|secret|key|signature|params")
_PASSWORD = re.compile(r"(?i)passw|compare(?:Sync)?\(|bcrypt|argon|\bhash|\bpin\b|otp|code\b")
_EMPTY = re.compile(r"null|undefined|false|0|\"\"|''|``|-1|\[\]|void 0")
_LITERAL = re.compile(r"[\"'`][^\"'`$]*[\"'`]|\d+")
_ID = re.compile(r"(?:(?<![a-z])(?:id|uid|sub|email|username)|I[dD]|Email|Name)[!)]*$")
_OPERATOR = re.compile(r"[(\[{]|[!=]==?|\s[<>]=?\s|\s(?:in|instanceof)\s")
_PATHNAME = re.compile(r"\b(?:pathname|nextUrl|path)\b|\breq(?:uest)?\.(?:url|originalUrl)\b")
_ADDRESS = re.compile(r"[\"'`](/[^\"'`\n]{0,200})[\"'`]")
_METHOD = re.compile(r"\s*[\w.]{0,30}\bmethod\s?[!=]==?\s?[\"'][A-Z]+[\"']\s*")

# --- What happens next ---
_REFUSAL = (
    r"(?:redirect|permanentRedirect|notFound|forbidden|unauthori[sz]ed|deny|reject)\w{0,20}\("
)
_THROWS = re.compile(rf"\bthrow\b|(?<![\w.]){_REFUSAL}")
_KEEPS_OUT = {
    "handler": re.compile(
        rf"\b(?:return|throw)\b|(?<![\w.]){_REFUSAL}|\.(?:status|code|redirect)\("
    ),
    "helper": _THROWS,
    "guard": re.compile(  # Express, Fastify, Hono: middleware that only returns lets people in
        rf"\bthrow\b|{_REFUSAL}|\.(?:status|code|sendStatus|json|send|text|end)\(|\bResponse\b"
        r"|\bnext\(\s?[\w\"'`]|\breturn\s+\w[\w.]*\("
    ),
}
_LETS_IN = re.compile(r"(?<![\w.])next\(\s?\)|\bNextResponse\.next\(|(?<![\w.])next\(\{")
_BAD_INPUT = re.compile(r"\b(?:400|402|405|409|41\d|422|429|50\d)\b")
_FORBIDDEN = re.compile(r"(?i)\b403\b|\bforbidden\b|permission-denied")
_NO_LOGIN = re.compile(
    r"(?i)\b401\b|unauthori[sz]ed|unauthenticated|redirect[^;]{0,60}(?:log-?in|sign-?in)"
)
_IS_ERROR = re.compile(r"(?i)(?:\w*err(?:or)?|\w*response|\w*denied|blocked|refus\w*|failure)")
_CHOICE = re.compile(  # req.isAdmin ? next() : res.status(403), return ok ? <Panel /> : null
    r"(?:\breturn\s*+\(?\s*+|=>\s*+)((?:[^;{}<>\n?]|\?\.|\?\?){1,200}?)\s\?\s[^;]{0,900}?\s:\s*\(?\s*"
    r"(?:null|undefined|<(?:Denied|Forbidden|Navigate|Redirect|p>|Login)|(?:res|reply|c)\.|redirect)"
)
_LAST_REFUSAL = re.compile(  # if (user) { return ... } throw new Error("Unauthorized")
    r"(?:\bthrow\b[^;{}]{1,200}(?:\{[^{}]*\})?[^;{}]{0,20}|\b(?:notFound|(?:un|for)\w{6,10})\([^;{}]{0,99}"
    r"|\b(?:return|res|reply)\b[^;]{1,200}\b40[13]\b[^;]{0,200});?[\s)}]{0,20};?\s*$"
)

# --- Calls ---
_CALL = re.compile(
    r"(?<![\w$.])((?:[A-Za-z_$][\w$]{0,60}[?!]?\.){0,3}[A-Za-z_$][\w$]{0,60})\s?"
    r"(?:<[^<>()]{0,60}>)?(?=\()|<([A-Z]\w{0,80})"
)
# getAuth().verifyIdToken(token): a check on what another call gave back
_THEN_CHECKS = re.compile(r"\)\s?\.\s?(verifyIdToken|verifySessionCookie)\s?(?=\()")
_KEYWORD = re.compile(r"async|if|for|while|switch|catch|return|function|await|typeof|new|super")
_ROLE_GUARD = re.compile(
    r"(?:require|ensure|assert|check|verify|enforce|authorize|guard|protect|restrict|only|with|is"
    r"|has)\w{0,30}(?:Admin|Role|Permission|Staff)|^(?:basicAuth|bearerAuth)$"
)
_LOGIN_GUARD = re.compile(
    r"(?:require|ensure|with|protect|enforce|assert|verify|check|need|only)_?\w{0,10}"
    r"(?:Auth|User|Session|Login|SignedIn|LoggedIn|JWT|Jwt)|^(?:authenticat\w*|expressjwt|jwt"
    r"|isAuthenticated|isLoggedIn|authenticateToken|authMiddleware)$"
)
_OWNER_GUARD = re.compile(
    r"\w{0,40}(?:[oO]wner|[oO]wns|[bB]elongs|[aA]ccess|[mM]ember)\w{0,40}$|can[A-Z]\w{1,40}$"
)
_ABOUT_BOTH = re.compile(
    r"^can(?:$|[A-Z])|[aA]ccess|[pP]ermission|[oO]wn|[bB]elong|[mM]ember|[aA]uthori[sz]"
)
_WRAPPER = re.compile(r"(?i)auth|protect|admin|user|action|session|procedure|staff|guard|secure")
_CHAINED = re.compile(r"\bauth\(\)\s*\)?\s*\.\s*(protect|verify\w{1,30})(?=\()")  # auth().protect()
_MIDDLEWARE = re.compile(r"\bmiddleware\s?[:(]\s?(?=\[)")
_CATCH = re.compile(r"\s*catch\s*(?:\([^()]*\))?\s*(?=\{)")
_RETURN = re.compile(r"\breturn\b(?=[\s(!\[{])")
_ARROW = re.compile(r"[^;{}]{0,400}?(?:\{[^{}]*\}[^;{}]{0,100}?)?=>\s*(?![\s{])")
_FILLED_IN = re.compile(r"\$\{([^{}]{1,200})\}")
_NAME = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]{0,80}")
_ASSIGNED = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{(?:[^{}]|\{[^{}]{0,200}\}){0,500}\}|\[[^\[\]]{0,200}\])"
    r"(?:\s?:[^=\n;]{0,200})?\s?=(?![=>])\s*|(?<![\w.$?])(\w{1,80})\s=\s(?![=>])"
)
_AWAIT = re.compile(r"[\s(!]*(?:await\s+)?[\s(]*(?:(?:Number|String|Boolean)\()?(?:await\s+)?")
_QUERY = re.compile(r"(?i)[\"'`]\s{0,99}select\s|\.find\w{0,20}\(|\.select\(|\.get\(")
# .eq("id", ...), .match({ ... }): without one, the database's own rules pick the row
_PICKS_ROW = re.compile(r"\.(?:eq|match|filter|in|or|contains)\(")
_SENT_BY_CALLER = re.compile(
    r"\breq(?:uest)?\??\.(?:body|query|params|headers|cookies|json|formData|nextUrl|data)\b"
    r"|\bsearchParams\b|\bformData\b|\bcookies\(\)"
    # Next.js: the parts of the address, `const { userId } = await params`
    r"|\bawait\s+(?:props\.)?params\b|(?<![\w.$])(?:props\.)?params\??\.|\A\s*params\b"
)
_EXPORTED = re.compile(
    r"\bexport\s+(?:default\s+)?(?:const\s+\w+\s?=\s?)?(?:async\s*)?(?:function\s*\w*\s?)?\($"
)
# const user = await getUserFromRequest(request), also when its code is not in the project
_FROM_REQUEST = re.compile(
    r"\b(?:get|require|verify|current)\w{0,20}(?:User|Session|Auth)\w{0,20}"
    r"\(\s?(?:req|request|ctx|c|event)?\s?\)"
)
_OWN_ID = re.compile(
    r"(?:(?<![a-z_])_?(?:id|uid|sub)[\"'`]?\s*[:,=]\s*|\bfindBy(?:Id|Pk)\w*\(\s*|\.doc\(\s*)$"
)
_PEOPLE = re.compile(
    r"(?i)[\"'`. ](?:\w{0,20}_)?(?:users?|profiles?|accounts?|sessions?|members?|\w{0,20}roles?"
    r"|customers?|staff|admins?|people|persons?|players?|clients?|owners?)\b"
)

MAX_LOOKS = 400  # in one function; these only matter in hostile files
MAX_DEEP = 40  # questions that lead to questions
MAX_STEPS = 1_000_000  # for a whole repo


class Checks:
    """Answers questions about the checks in one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo, self.steps, self.deep = repo, 0, 0
        self._scopes: dict[tuple, Scope] = {}
        names: set[str] = set()
        for path, text in repo.files.items():
            if is_code(path) and re.search(r"(?i)cookie|session|token|jwt", text):
                found = islice(_REMEMBERED.finditer(text), 50)
                names.update(next(filter(None, m.groups())) for m in found)
        own = "|".join(sorted(n for n in names if not _NOT_A_VISITOR.fullmatch(n))[:200]) or r"\b\B"
        self.visitor = re.compile(
            rf"{_VISITOR}|\b(?:req(?:uest)?|res\.locals|ctx|context|c\.var)[?!]?\.(?:{own})\b"
            rf"|\bc(?:tx|ontext)?\.get\(\s?[\"'](?:{own})[\"']"
        )

    def scope(self, place: Place, given: frozenset[str] = frozenset(), url: str = "") -> Scope:
        key = place, given, url
        if key not in self._scopes:
            self._scopes[key] = Scope(self, place, given, url)
        return self._scopes[key]

    def wall(
        self, place: Place, mode: str = "handler", url: str = "", skip: tuple[Span, ...] = ()
    ) -> Pass:
        """What everyone who comes to the end of this code has in common.

        mode "handler": a `return` keeps people out. "guard": the code is middleware, so it has to
        answer. "helper": the code that calls it goes on, unless the helper throws.
        """
        scope = self.scope(place, url=url)
        return scope.once(("wall", mode, skip), lambda: scope.wall(mode, skip))

    def declared(self, path: str, name: str) -> list[Place]:
        """The functions in this repo that a name can mean."""
        for _ in range(3):  # import { a } from "./a"; export { a }
            found = definitions(self.repo, path, name)
            origin = parse(self.repo.files[path]).imports.get(name.partition(".")[0], ("", ""))
            file = imported_file(self.repo, path, origin[1])
            if found or not file or name not in parse(self.repo.files[file]).imports:
                break
            path = file
        if not found and re.match(r"(?:fastify|app|server|instance)\.", name):
            # fastify.decorate("needMaker", async (req) => ...)
            decorated = re.compile(rf"\bdecorate\(\s?[\"']{name.rpartition('.')[2]}[\"']\s?,\s?")
            for file, text in self.repo.files.items():
                if "decorate(" in text and is_code(file):
                    source = parse(text)
                    if match := decorated.search(source.code):
                        opener = source.bare.find("(", match.start())
                        return [(file, match.end(), source.pairs.get(opener, match.end()))]
        return [(file, piece.start, piece.end) for file, piece in found[:3]]

    def by_name(self, name: str, text: str, seen: Pass | None = None) -> Pass:
        """Judge a guard by its name, and by what BREAK saw in its code (None: no code).
        `text` is the whole call."""
        last, level = name.rpartition(".")[2], Pass.ANYONE
        if last == "protect" and re.search(r"(?i)auth", name):  # Clerk
            level = Pass.CERTAIN if re.search(r"role|permission", text) else Pass.ACCOUNT
        elif not re.search(r"(?i)limit|logger|cors|pars|error|token(?:izer|s$)", last):
            is_guard = _LOGIN_GUARD.search(last) or name == "passport.authenticate"
            level = Pass.CERTAIN if _ROLE_GUARD.search(last) else Pass(2 * bool(is_guard))
        roles = re.findall(r"[\"'`]\w+[\"'`]", text.partition("(")[2][:200])
        if (seen or level) is Pass.CERTAIN and roles and all(map(_EVERYONES_ROLE.fullmatch, roles)):
            return Pass.ACCOUNT  # requireRole("member")
        if seen is Pass.ANYONE:  # it is called requireUser: better unsure than "everyone"
            return min(level, Pass.WEAK)
        return level if seen is None else seen

    def guard(self, path: str, start: int, end: int, url: str = "") -> Pass:
        """One middleware: requireLogin, requireRole("vet"), (req, res, next) => ..."""
        source = parse(self.repo.files[path])
        name = re.match(r"(?!async\b|function\b|\w+\s*=>)[\w$.]+", source.bare[start:end])
        if not name:
            return self.wall((path, start, end), "guard", url)
        places, (root, _, last) = self.declared(path, name[0]), name[0].partition(".")
        for file, a, b in self.declared(path, root) if last and not places else ():
            # auth = { required: jwt({ ... }) }
            made = re.compile(rf"\b{re.escape(last)}\s*:\s*(\w+)\(([^()]{{0,500}})")
            if found := made.search(parse(self.repo.files[file]).code, a, b):
                optional = re.search(r"credentialsRequired\s*:\s*false", found[2])
                return Pass.ANYONE if optional else self.by_name(found[1], found[0])
        seen = max((self.wall(place, "guard", url) for place in places), default=None)
        if seen is None and own_code(self.repo, path, name[0]):
            seen = Pass.ANYONE  # its code can't be found, so its name alone says "not sure"
        return self.by_name(name[0], source.code[start:end], seen)


class Scope:
    """One function: what its names stand for, what its conditions prove, and whom it stops."""

    def __init__(self, checks: Checks, place: Place, given: frozenset[str], url: str) -> None:
        self.checks, self.given = checks, given  # given: parameters that hold the visitor
        self.url = url  # for middleware: the address of the door that we look at
        self.path, self.start, self.end = place
        self.source = parse(checks.repo.files[self.path])
        self.code, self.bare = self.source.code, self.source.bare
        self.ifs = ifs(self.source, self.start, self.end)
        self.elses = elses(self.source, self.start, self.end)
        self.values: dict[str, tuple[int, str]] = {}  # name -> (its value, all names on the left)
        for match in islice(_ASSIGNED.finditer(self.code, self.start, self.end), MAX_LOOKS):
            for name in bound_names(match[1] or match[2]):
                known = self.values.get(name)  # let user = null; user = await getUser()
                if not known or _EMPTY.match(self.code, known[0]):
                    self.values[name] = match.end(), match[1] or match[2]
        self._known: dict[tuple, Pass] = {}
        self._calls: list[tuple[str, int, int]] | None = None

    def once(self, key: tuple, work: Callable[[], Pass]) -> Pass:
        """Do this work once, and remember the answer."""
        checks = self.checks
        if key not in self._known:
            self._known[key] = Pass.ANYONE  # in case two helpers call each other
            checks.steps += 1
            if checks.steps > MAX_STEPS:
                self._known[key] = Pass.WEAK  # BREAK gave up, so it must not say "everyone"
            elif checks.deep < MAX_DEEP:
                checks.deep += 1
                self._known[key] = work()
                checks.deep -= 1
        return self._known[key]

    def value(self, name: str) -> Span | None:
        if name not in self.values:
            return None
        at = self.values[name][0]
        return at, expression_end(self.source, at, self.end)

    def origin(self, text: str) -> str:
        """The text itself, or the value of the variable that it names."""
        name = text.strip("!?() ")
        if span := self.value(name):
            return self.code[slice(*span)][:500]
        if name.isidentifier() and (places := self.checks.declared(self.path, name)):
            file, start, end = places[0]
            return parse(self.checks.repo.files[file]).code[start : min(end, start + 2000)]
        return text

    def _root(self, text: str) -> str:
        """Where a value comes from: for `user.role`, the value of `user`"""
        root = re.match(r"\W*(\w+)", text)
        return self.origin(root[1]) if root else ""

    # --- What an expression proves ---

    def prove(self, start: int, end: int, want: bool) -> Pass:
        while start < end and self.bare[start].isspace():
            start += 1
        while end > start and self.bare[end - 1].isspace():
            end -= 1
        if start >= end:
            return Pass.ANYONE
        return self.once((start, end, want), lambda: self._prove(start, end, want))

    def _prove(self, start: int, end: int, want: bool) -> Pass:
        bare, source, text = self.bare, self.source, self.code[start:end]
        if bare[start] == "(" and source.pairs.get(start) == end - 1:
            return self.prove(start + 1, end - 1, want)
        for operator, all_needed in (("||", not want), ("&&", want), ("??", not want)):
            found = split_on(source, start, end, operator)
            if len(found) > 1:
                levels = [self.prove(*part, want) for part in found]
                return max(levels) if all_needed else min(levels)
        if bare[start] == "!" and bare[start + 1] != "=":
            return self.prove(start + 1, end, not want)
        for word in ("await ", "Boolean"):
            if bare.startswith(word, start):
                return self.prove(start + len(word), end, want)
        never = (
            _EMPTY.fullmatch(text) or _METHOD.fullmatch(text) and re.search("OPTIONS|HEAD", text)
        )
        if never:  # `user.isAdmin ?? false`: false is never true. And OPTIONS is no real visit.
            return Pass.NOBODY if want else Pass.ANYONE
        about_address, says = self._address(text)
        if about_address:
            return Pass.ANYONE if says is None or says is want else Pass.NOBODY
        at = start
        while match := _OPERATOR.search(bare, at, end):
            if match[0] in "([{":
                at = max(source.pairs.get(match.start(), at) + 1, match.end())
                continue
            left, right, sign = (start, match.start()), (match.end(), end), match[0].strip()
            if sign[0] in "=!":
                return self._compared(left, right, (sign[0] == "=") == want)
            result = self.value(self.code[slice(*(right if sign == "in" else left))].strip())
            if sign[0] == "i":  # access instanceof Response, "error" in access
                is_error = re.search(r"instanceof\s+Response|error|refus|response", text)
                fails = result and is_error and not want
                return self._field(result, "error", False) if fails else Pass.ANYONE
            is_count = sign == ">" and _EMPTY.fullmatch(self.code[slice(*right)].strip())
            return self.prove(*left, want) if is_count else Pass.ANYONE
        return self._term(start, end, want)

    def _address(self, text: str) -> tuple[bool, bool | None]:
        """(is this about the address, is it true for this door). None if BREAK can't tell."""
        name = re.match(r"\s*([\w$]+)\s*(?:\.\s*(?:some|includes|find)\s*)?\(", text)
        listed = self.origin(name[1]) if name else ""
        matcher = "createRouteMatcher" in listed
        if not matcher and not _PATHNAME.search(text):
            return False, None
        for word in re.findall(r"(?:With|includes)\(\s*(\w+)\s*\)|===?\s*(\w+)", text):
            listed += self.origin(word[0] or word[1])
        found = _ADDRESS.findall(text) + _ADDRESS.findall(listed)
        if not self.url or not found or re.search(r"\.(?:test|match|endsWith)\(", text):
            return True, None
        urls = {
            self.url,
            re.sub(r"^/\[[^/]*\]", "", self.url) or "/",
        }  # [locale]/admin is /en/admin
        if matcher:
            covers = {matcher_covers(a, u) for a in found for u in urls}
        elif "startsWith" in text:
            covers = {u.startswith(a) for a in found for u in urls}
        else:
            covers = {a.rstrip("/") == u.rstrip("/") for a in found for u in urls}
        if True not in covers and None in covers:
            return True, None
        return True, (True in covers) != ("!=" in text)

    def _compared(self, left: Span, right: Span, equal: bool) -> Pass:
        a, b = self.code[slice(*left)].strip(), self.code[slice(*right)].strip()
        if _EMPTY.fullmatch(a) or _LITERAL.fullmatch(a):
            left, right, a, b = right, left, b, a
        if a.startswith("typeof "):  # typeof user === "object", typeof user !== "undefined"
            return self.prove(left[0] + 7, left[1], equal != ("undefined" in b))
        if _EMPTY.fullmatch(b):
            return self.prove(*left, not equal)
        last, claimed = re.split(r"\W+", a.rstrip("!)?"))[-1], self._claimed(a) or self._claimed(b)
        if b == "true":  # req.user.ranger !== true
            level = self.prove(*left, equal)
            special = equal and level is Pass.ACCOUNT and "." in a and not claimed
            return Pass.CERTAIN if special and not _NOT_SPECIAL.search(last) else level
        if not equal or _DEVELOPMENT.search(f"{a} {b}"):
            return Pass.ANYONE
        knows, sources = [self.who(*left), self.who(*right)], [self.origin(a), self.origin(b)]
        level = max(knows)
        if any(map(_ENV.search, sources)):  # compared with a secret that only the server knows
            other = sources[0] if _ENV.search(sources[1]) else sources[1]
            asks = level >= Pass.ACCOUNT or claimed or _FROM_CALLER.search(other)
            return Pass.CERTAIN if asks else Pass.ANYONE
        if _ROLE.search(a) or _ROLE.search(b):
            return self._role(level, a, [b])
        if claimed or level < Pass.ACCOUNT:
            return Pass.ACCOUNT if '"authenticated"' in b else min(level, Pass.WEAK)
        if _LITERAL.fullmatch(b):  # user.kind === "ranger", user.email === "me@x.com"
            special = re.search(r"(?i)kind|type|group|position|rank|email|^id$", last)
            common = _NOT_SPECIAL.search(b) and "@" not in b or _EVERYONES_ROLE.fullmatch(b)
            return Pass.CERTAIN if special and not common else Pass.ACCOUNT
        me = a if knows[0] >= knows[1] else b
        return Pass.OWNER if _ID.search(a) or _ID.search(b) or me.isidentifier() else Pass.ACCOUNT

    def _role(self, level: Pass, holder: str, roles: list[str]) -> Pass:
        """Somebody has one of these roles. Is it the visitor, and is it a special role?"""
        if self._claimed(holder):
            return min(level, Pass.WEAK)
        if any(map(_EVERYONES_ROLE.fullmatch, roles)):
            return max(level, Pass.WEAK)
        is_somebody = level >= Pass.ACCOUNT or self._own_row(holder)
        return Pass.CERTAIN if is_somebody else Pass.UNKNOWN

    def _own_row(self, holder: str) -> bool:
        """Is this a row of the database, and did the visitor's own session choose which one?"""
        root = re.match(r"\W*(\w+)", holder)
        value = self.value(root[1]) if root else None
        text = self.code[slice(*value)] if value else self._root(holder)
        if not _QUERY.search(text):
            return False
        # An id that a cookie, a header or the body merely says chooses nothing
        if value and any(not self._sent(a, b) for a, b in self.visitors_in(*value)):
            return True
        for found in islice(_NAME.finditer(text), 40):  # [user.id]: where does `user` come from?
            if _FROM_REQUEST.search(self.origin(found[0].partition(".")[0])):
                return True
        if SESSION_KEY.search(text) or LOGS_IN.search(self.code, self.start, self.end):
            return True
        return ".from(" in text and not _PICKS_ROW.search(text)

    def _claimed(self, text: str) -> bool:
        return any(_CLAIMED.search(t) or _FROM_FORM.match(t) for t in (text, self._root(text)))

    def _term(self, start: int, end: int, want: bool) -> Pass:
        """A term without a comparison: `user`, `me.isVet`, `isAdmin(user)`, `list.includes(x)`."""
        text, opener = self.code[start:end], self.bare.find("(", start, end)
        if opener > 0 and re.search(r"\.(?:includes|has|some)\s?$", self.bare[start:opener]):
            return self._listed(start, opener) if want else Pass.ANYONE
        call = _CALL.match(self.bare, start, end)
        if call and call[1]:
            return self._called(call[1], start, end, want)
        root = re.match(r"([A-Za-z_$][\w$]*)([\w$.?!\[\]\"']*)", text)
        if not root:  # { user, role }
            is_visitor = text[:1] == "{" and next(self.visitors_in(start, end), None)
            return Pass.ACCOUNT if want and is_visitor else Pass.ANYONE
        rest, value, level = re.sub(r"[?!]|\[0\]", "", root[2]), self.value(root[1]), Pass.ANYONE
        if value:
            if want and rest in ("", ".length", ".data") and _ROLE_FILTER.search(self.code, *value):
                if next(self.visitors_in(*value), None):
                    return Pass.CERTAIN  # the row that says that this visitor is an admin
            names = self.values[root[1]][1]
            if not rest and names[0] not in "{[":
                return self.prove(*value, want)
            if not rest:  # const { user: me, error } = await requireUser()
                renamed = re.search(rf"(\w+)\s?:\s?(?:\{{[^{{}}]*)?\b{re.escape(root[1])}\b", names)
                rest = f".{renamed[1] if renamed else root[1]}"
            field = re.match(r"\W*(\w*)", rest)[1]
            level = self._field(value, field, want)
            if _IS_ERROR.fullmatch(field):
                return level if want else max(level, self.who(*value))
        if not want:
            return max(level, Pass.ACCOUNT) if re.search(r"(?i)anonymous$|guest$", rest) else level
        level = max(level, self.who(start, end))
        special = _ROLE.search(rest) or _SPECIAL.search(rest) and not _NOT_SPECIAL.search(text)
        if level is Pass.ACCOUNT and special and not _NOT_SPECIAL.search(rest):
            return Pass.WEAK if self._claimed(text) else Pass.CERTAIN
        return level

    def _field(self, value: Span, field: str, want: bool) -> Pass:
        """What does `result.ok` prove, where result = await checkAdmin()?"""
        call = _CALL.match(self.bare, _AWAIT.match(self.bare, value[0]).end(), value[1])
        return self._proves(call[1], *value, want, field) if call and call[1] else Pass.ANYONE

    def _proves(self, name: str, start: int, end: int, want: bool, field: str = "") -> Pass:
        """What we know if the answer of this helper (or a field of it) is truthy or falsy."""
        level = Pass.ANYONE
        for place in self.checks.declared(self.path, name):
            other = self.checks.scope(place, self.given_to(start, end, place))
            key = "answer", want, field
            level = max(level, other.once(key, lambda other=other: other.answer(want, field)))
        return level

    def _listed(self, start: int, opener: int) -> Pass:
        """["admin", "vet"].includes(user.role), ADMINS.includes(user.email), ids.includes(me.id)"""
        inside = opener + 1, self.source.pairs.get(opener, opener)
        value, listed, level = (
            self.code[slice(*inside)].strip(),
            self.code[start:opener],
            self.who(*inside),
        )
        if _ROLE.search(value):
            source = listed if "[" in listed else self._root(listed)
            return self._role(level, value, re.findall(r"[\"'`]\w+[\"'`]", source))
        if _ROLE.search(listed) and _LITERAL.fullmatch(value):  # user.roles.includes("admin")
            return self._role(self.who(start, opener), listed, [value])
        if self._claimed(value) or level < Pass.ACCOUNT:
            return min(level, Pass.WEAK)
        if re.search(r"(?i)email$", value) and re.search(r"(?i)admin|staff|allow", listed):
            return Pass.CERTAIN
        return Pass.OWNER if _ID.search(value) else Pass.ACCOUNT

    def _called(self, name: str, start: int, end: int, want: bool) -> Pass:
        text, last = self.code[start:end], name.rpartition(".")[2]
        looks_like_check = _ROLE_GUARD.search(last) or _OWNER_GUARD.match(last)
        if self.checks.declared(self.path, name):
            level = self._proves(name, start, end, want)
            if level is Pass.CERTAIN and self._claimed(text):
                return Pass.WEAK
            if level or not want:
                return level
            return Pass.UNKNOWN if looks_like_check else self.who(start, end)
        if not want:
            return Pass.ANYONE
        if _SIGNED.search(text):
            whole = self.code[self.start : self.end]  # which secret is it compared with?
            ours = "timingSafeEqual" not in text or re.search(r"createHmac|\benv\b|SECRET", whole)
            return Pass.CERTAIN if ours else Pass.WEAK
        if own_code(self.checks.repo, self.path, name):  # ours, but its code can't be found
            named = looks_like_check or self.checks.by_name(name, text)
            return max(self.who(start, end), Pass.WEAK if named else Pass.ANYONE)
        opener = self.bare.find("(", start, end)
        if last == "equals":  # order.owner.equals(req.user._id)
            level = max(self.who(start, opener), self.who(opener + 1, end - 1))
            return Pass.OWNER if level >= Pass.ACCOUNT else Pass.ANYONE
        if looks_like_check and self.is_who(opener, end):
            return Pass.CERTAIN if _ROLE_GUARD.search(last) else Pass.OWNER
        return max(self.who(start, end), min(self.checks.by_name(name, text), Pass.ACCOUNT))

    # --- Is this value the visitor? ---

    def who(self, start: int, end: int) -> Pass:
        """ACCOUNT if this value is the signed-in visitor (or something of them), WEAK if it is
        only what a cookie or header says."""
        return self.once((start, end), lambda: self._who(start, min(end, start + 1500)))

    def _who(self, start: int, end: int) -> Pass:
        text, first = self.code[start:end], _AWAIT.match(self.bare, start).end()
        verified = _VERIFIES.search(text)
        if _CLAIMED.search(text) and not verified:
            return Pass.WEAK
        if verified or _LOOKS_UP.search(text) or self.checks.visitor.match(self.code, first):
            return Pass.ACCOUNT
        root, call = _NAME.match(self.bare, first, end), _CALL.match(self.bare, first, end)
        if root and self._is_given(root[0], start):
            return Pass.ACCOUNT
        if root and (value := self.value(root[0])):
            return Pass.ANYONE if value[0] <= start < value[1] else self.who(*value)
        if call and call[1] and (level := self._proves(call[1], start, end, True)):
            return min(level, Pass.ACCOUNT)
        if _QUERY.search(text):  # `select ... where token = ...`: the database knows whose it is
            keyed = SESSION_KEY.search(text)
            for at, stop in self.visitors_in(start, end, cookies=True):
                if not keyed and self._sent(at, stop):
                    continue  # an id from a cookie or header: the caller picks the row
                if _OWN_ID.search(self.code[max(at - 60, start) : at]) or _PEOPLE.search(text):
                    return Pass.ACCOUNT
        is_login = _COOKIE.search(text) and _LOGIN_WORD.search(text)
        return Pass.WEAK if is_login else Pass.ANYONE

    def _is_given(self, name: str, at: int) -> bool:
        """withUser(async (req, user) => ...), onCall(async ({ auth, data }) => ...)"""
        if name in self.given or not _GIVEN_NAME.fullmatch(name):
            return name in self.given
        if f"!{name}" in self.given or self._action_argument(name, at):
            return False
        for _, _, opener in around(self.source, at, self.start):
            head = self.bare[max(opener - 300, self.start) : opener]
            arrow = re.search(r"\(([^()]*)\)[^()]*$", head) if self.bare[opener] == "{" else None
            if arrow and re.search(rf"\b{re.escape(name)}\b", arrow[1]):
                return True
        return False

    def _action_argument(self, name: str, at: int) -> bool:
        """wipe(userId) in a "use server" file: whoever calls the action chooses the value."""
        for _, _, opener in around(self.source, at, self.start):
            if self.bare[opener] != "{":
                continue
            head = self.bare[max(opener - 300, 0) : opener]
            arrow = re.search(r"\(([^()]*)\)[^()]*$", head)
            if arrow and re.search(rf"\b{re.escape(name)}\b", arrow[1]):
                server = "use server" in self.code[:2000] + self.code[opener : opener + 80]
                return server and bool(_EXPORTED.search(head[: arrow.start() + 1]))
        return False

    def _sent(self, start: int, end: int) -> bool:
        """Is this value plainly something that the caller sent?"""
        name = _NAME.match(self.bare, _AWAIT.match(self.bare, start).end(), end)
        root = name[0].partition(".")[0] if name else ""
        texts = self.code[start:end], self.origin(root) if root else ""
        return any(map(_SENT_BY_CALLER.search, texts)) or self._action_argument(root, start)

    def visitors_in(self, start: int, end: int, cookies: bool = False) -> Iterator[Span]:
        """Where the visitor is named: `user.id`, `session.user.email`, `userId`."""
        for match in islice(self.checks.visitor.finditer(self.code, start, end), 100):
            yield match.span()
        if cookies and (cookie := _COOKIE.search(self.code, start, end)):
            yield cookie.span()
        found = list(islice(_NAME.finditer(self.bare, start, end), MAX_LOOKS))
        for filled in islice(_FILLED_IN.finditer(self.code, start, end), 50):  # `id = ${user.id}`
            found += _NAME.finditer(self.code, *filled.span(1))
        for match in found:
            value = self.value(match[0])
            if value and value[0] <= match.start() < value[1]:
                continue
            if self._is_given(match[0], match.start()) or value and self._from_visitor(*value):
                yield match.span()

    def _from_visitor(self, start: int, end: int) -> bool:
        """const me = await db.user.findUnique({ where: { id: session.user.id } })"""
        inside = lambda: Pass(bool(next(self.visitors_in(start, end), None)))  # noqa: E731
        return bool(self.who(start, end) or self.once(("inside", start, end), inside))

    def is_who(self, start: int, end: int) -> bool:
        """Is this value the visitor or their id, and not just their name or picture?"""
        return any(self.is_id(a, b) for a, b in self.visitors_in(start, end))

    def is_id(self, start: int, end: int) -> bool:
        after = self.code[end : end + 20]
        return not _NOT_WHO.match(after) and not _NOT_WHO.search(self.code[start:end])

    def _arguments(self, opener: int) -> list[Span]:
        """The values in f(a, { b, c }): a, b and c"""
        found = split(self.source, opener) if opener >= 0 else []
        in_object = (split(self.source, a) if self.bare[a] == "{" else [(a, b)] for a, b in found)
        return [value for values in in_object for value in values]

    def given_to(self, at: int, stop: int, helper: Place) -> frozenset[str]:
        """The parameters of a helper that get the visitor: getOrders(user.id)"""
        other = parse(self.checks.repo.files[helper[0]])
        opener, first = self.bare.find("(", at, stop), other.bare.find("(", helper[1])
        names: set[str] = set()
        if opener < 0 or first < 0 or self.bare[at] == "<":
            return frozenset()
        for value, parameter in zip(split(self.source, opener), split(other, first), strict=False):
            text = other.code[slice(*parameter)].partition("}")[0]
            if text.startswith("{") and self.bare[value[0]] == "{":  # f({ id, userId: user.id })
                inside = [v for v in split(self.source, value[0]) if self.is_who(*v)]
                names.update(re.match(r"\W*(\w*)", self.code[a:b])[1] for a, b in inside)
            elif self.is_who(*value):  # a parameter `user`, or `{ user, id }: Auth`
                names.update(re.findall(r"\w+" if text[:1] == "{" else r"^\w+", text))
            elif self._sent(*value):
                names.update(f"!{word}" for word in re.findall(r"^\w+", text))
        return frozenset(names)

    def asks_about(self, name: str, start: int, end: int) -> bool:
        """canEdit(user, postId): does a check get the visitor and something else?"""
        if not _ABOUT_BOTH.search(name.rpartition(".")[2]):
            return False
        values = self._arguments(self.bare.find("(", start, end))
        known = {self.is_who(a, b) for a, b in values if not _LITERAL.fullmatch(self.code[a:b])}
        return len(known) == 2

    # --- What a whole function proves ---

    def runs(self, at: int, skip: tuple[Span, ...] = ()) -> bool | None:
        """Does this line always run? None: never for this door, or it is another function's."""
        always = True
        if any(start <= at < end for start, end in skip):
            return None
        for kind, condition, _ in around(self.source, at, self.start):
            if kind in ("callback", "function"):
                return None
            if kind == "if" and not _METHOD.fullmatch(self.code[slice(*condition)]):
                if self.prove(*condition, True) is Pass.NOBODY:
                    return None
                always &= self.prove(*condition, False) is Pass.NOBODY
            always &= kind != "branch"
        for condition, want in self._depends(at):
            if _METHOD.fullmatch(self.code[slice(*condition)]):
                continue
            if self.prove(*condition, want) is Pass.NOBODY:
                return None
            always &= self.prove(*condition, not want) is Pass.NOBODY
        return always

    def _depends(self, at: int) -> Iterator[tuple[Span, bool]]:
        """The conditions without braces around a line: [(condition, the value it must have)]."""
        for condition, body, _ in self.ifs:
            if body[0] <= at < body[1] and self.bare[body[0]] != "{":
                yield condition, True
        for condition, body, other in self.elses:
            stopped = _THROWS.search(own_text(self.source, body))
            if other[0] <= at < other[1] and self.bare[other[0]] != "{" and not stopped:
                yield condition, False
        yield from choices(self.source, at, self.start)

    def calls(self) -> list[tuple[str, int, int]]:
        """(name, start, end) of every call in this code."""
        if self._calls is None:
            found = [(m[1] or m[2], m.start(), m.end())
                     for m in islice(_CALL.finditer(self.bare, self.start, self.end), MAX_LOOKS)
                     if not self.bare.endswith("function ", 0, m.start())]  # fmt: skip
            found += [(f"auth.{m[1]}", m.start(1), m.end())
                      for m in _CHAINED.finditer(self.bare, self.start, self.end)]  # fmt: skip
            found += [(m[1], m.start(1), m.end())
                      for m in _THEN_CHECKS.finditer(self.bare, self.start, self.end)]  # fmt: skip
            pairs = self.source.pairs
            self._calls = [
                (name, start, pairs.get(opener, opener) + 1)
                for name, start, opener in found
                if not _KEYWORD.fullmatch(name)
            ]
        return self._calls

    def wall(self, mode: str, skip: tuple[Span, ...]) -> Pass:
        actions = INLINE_ACTION.finditer(self.code, self.start + 1, self.end)  # doors of their own
        skip += tuple((m.start(), self.source.pairs.get(m.start(2), m.end())) for m in actions)
        level, ways = Pass.ANYONE, []
        changes = first_change(self.source, self.start, self.end)

        def in_time(found: Pass, at: int, throws: bool = True) -> Pass:
            """A check after the first change of data, or one whose error is caught, is weak."""
            caught = found and throws and swallowed(self.source, at, self.start, self.end)
            return min(found, Pass.WEAK) if at > changes or caught else found

        for condition, body, at in self.ifs:
            runs, after = self.runs(at, skip), own_text(self.source, body)
            if runs is None or self.prove(*condition, True) is Pass.NOBODY:
                continue
            found = self._refusal(condition, body, after, mode)
            found = in_time(found, at, not re.search(r"\breturn\b", after))
            if runs and self._goes_on(after, mode) and (mode == "guard" or found is Pass.ANYONE):
                ways.append((condition, after))
            else:
                level = max(level, found if runs else min(found, Pass.WEAK))
        for match in _CHOICE.finditer(self.code, self.start, self.end) if mode != "helper" else ():
            if self.runs(match.start(1), skip):
                level = max(level, self.prove(*match.span(1), True))
        for name, start, end in self.calls():
            if any(a <= start < b for (a, b), _, _ in self.ifs):
                continue
            found = in_time(self._stops(name, start, end, mode), start)
            if found > level and (runs := self.runs(start, skip)) is not None:
                is_guard = self.checks.by_name(name, "") is not Pass.ANYONE
                level = found if runs else max(level, Pass(is_guard))
        for used in _MIDDLEWARE.finditer(self.bare, self.start, self.end):  # TanStack Start
            for start, end in split(self.source, used.end()):
                level = max(level, self.checks.guard(self.path, start, end, self.url))
        return self._after_ways(level, ways, mode) if ways else min(level, Pass.CERTAIN)

    def _after_ways(self, level: Pass, ways: list, mode: str) -> Pass:
        """`if (...) return next()` lets some people in before the checks that follow."""
        lowest = min(self.prove(*condition, True) for condition, _ in ways)
        last = _LAST_REFUSAL.search(self.code, max(self.end - 500, self.start), self.end)
        if last and not any(a <= last.start() < b for _, (a, b), _ in self.ifs):
            return max(level, min(lowest, Pass.CERTAIN))
        if mode == "handler" or lowest >= level:
            return min(level, Pass.CERTAIN)
        for condition, after in ways:
            for_all = self.prove(*condition, False) is Pass.NOBODY  # a public address
            if for_all or re.search(r"\breturn\s+(?:null|undefined|false)\b", after):
                return Pass.ANYONE
        return min(level, Pass.WEAK)  # guests, or only during development? BREAK can't tell.

    def _goes_on(self, after: str, mode: str) -> bool:
        if mode == "guard":
            silent = re.search(r"\breturn(?:\s+(?:null|undefined))?\s*(?:[;}]|\n|$)", after)
            return bool(_LETS_IN.search(after) or silent and not _KEEPS_OUT[mode].search(after))
        refuses = _THROWS.search(after) or _FORBIDDEN.search(after) or _NO_LOGIN.search(after)
        return "return" in after and not refuses

    def _refusal(self, condition: Span, body: Span, after: str, mode: str) -> Pass:
        """What is known about people who come past `if (condition) { after }`."""
        asks_login, forbids = _NO_LOGIN.search(after), _FORBIDDEN.search(after)
        if not _KEEPS_OUT[mode].search(after) and not self._calls_thrower(after):
            return Pass.ANYONE
        if not (_THROWS.search(after) or asks_login or forbids) and "await" in after:
            return Pass.ANYONE  # if (!isAdmin) return ownOrders(): another way, not a refusal
        level = self.prove(*condition, False)
        if level is Pass.NOBODY:
            return Pass.ANYONE  # everybody is sent on, such as from / to /home
        stops = self._calls_thrower(after) or halts(self.source, after, body[0], self.end)
        if not stops:  # res.status(403) without return: the next lines still run
            return min(level, Pass.WEAK) if level else Pass.ANYONE
        if level >= Pass.ACCOUNT:
            return level
        text = self.code[slice(*condition)]
        names = [n for n in re.findall(r"(?<![\w.])[a-z]\w*", text)[:5] if n in self.values]
        if _BAD_INPUT.search(after) or _PASSWORD.search(text + " ".join(map(self.origin, names))):
            return Pass.ANYONE
        return Pass.UNKNOWN if forbids else Pass.WEAK if asks_login else level

    def _calls_thrower(self, after: str) -> bool:
        """if (!user) stopHere(): does this helper always throw?"""
        call = re.match(r"[\s{]*(?:await\s+)?(\w+)\(", after)
        places = self.checks.declared(self.path, call[1])[:1] if call else []
        return any(_THROWS.search(own_text(parse(self.checks.repo.files[file]), (start, end)))
                   for file, start, end in places)  # fmt: skip

    def _stops(self, name: str, start: int, end: int, mode: str) -> Pass:
        """What a call proves, whatever the code does with the answer."""
        text, checks = self.code[start:end], self.checks
        signed = _SIGNED.search(f"{name}(")
        if signed or _VERIFIES.search(f"{name}(") or _VERIFIES.match(text):
            if "timingSafeEqual" in name or not self._catch_refuses(start, mode):
                return Pass.ANYONE
            return Pass.CERTAIN if signed else Pass.ACCOUNT
        head = self.bare[self.start : start]  # export const POST = withUser(async ...)
        leads = not re.search(r"[{;]|=>", re.sub(r"\{[^{}]*\}", "", head))
        if "." in name and leads and _WRAPPER.search(name.partition(".")[0]):
            name = name.partition(".")[0]  # authAction.schema(...).action(...)
        whole = leads or re.search(r"(?:\breturn|=>)\s+(?:await\s+)?$", head[-40:])
        found = [
            checks.wall(place, "handler" if whole else "helper", self.url)
            for place in checks.declared(self.path, name)
            if not (place[0] == self.path and place[1] <= self.start < place[2])
            and not parse(checks.repo.files[place[0]]).is_client
        ]
        if found and not self.bare[start] == "<" and self._not_awaited(name, start):
            return min(max(found), Pass.WEAK)
        seen = max(found, default=None)
        if seen is None and own_code(checks.repo, self.path, name):
            seen = Pass.ANYONE
        # `await isAdmin();` asks yes or no and throws the answer away. And deep inside other
        # helpers, a name such as verifySessionCookie says little.
        only_asks = re.search(r"(?:^|\.)(?:is|has|can|get)[A-Z_]\w*$", name)
        if only_asks or seen is Pass.ANYONE and checks.deep > 1:
            return seen or Pass.ANYONE
        return checks.by_name(name, text, seen)

    def _not_awaited(self, name: str, at: int) -> bool:
        """A check that nobody waits for, or whose refusal nobody hears."""
        for file, start, end in self.checks.declared(self.path, name)[:1]:
            other = parse(self.checks.repo.files[file])
            if answer_ignored((start, end), other, self.source, at, self.end):
                return True
            return not_awaited(other, start, self.source, at)
        return False

    def _catch_refuses(self, at: int, mode: str) -> bool:
        """try { jwt.verify(token) } catch { return res.status(401) }: does it keep people out?"""
        for _, _, opener in around(self.source, at, self.start):
            if before(self.bare, opener).endswith("try"):
                caught = _CATCH.match(self.bare, self.source.pairs[opener] + 1)
                end = self.source.pairs.get(caught.end(), caught.end()) if caught else 0
                return not caught or bool(_KEEPS_OUT[mode].search(self.code, caught.end(), end))
        return True

    def answer(self, want: bool, field: str) -> Pass:
        """What do we know if this function returned something truthy (or falsy)?"""
        level, is_error = Pass.ANYONE, bool(_IS_ERROR.fullmatch(field))
        for condition, body, at in self.ifs:
            after = own_text(self.source, body)
            returned = re.search(r"\breturn\b\s*([^;\n]{0,300})", after)
            value = returned[1].strip() if returned else ""
            if value.startswith("true") or not self.runs(at):
                continue
            says_no = (
                (is_error != want) if field else bool(not value or _EMPTY.match(value)) == want
            )
            if _THROWS.search(after) if not returned else says_no:
                level = max(level, self.prove(*condition, False) % Pass.NOBODY)
        for name, start, end in self.calls():
            if self.runs(start):
                level = max(level, self._stops(name, start, end, "helper"))
        return Pass(max(level, self._returns())) if want else Pass(level)

    def _returns(self) -> Pass:
        """The weakest of the things that this function can say yes with."""
        spans = [m.end() for m in islice(_RETURN.finditer(self.bare, self.start, self.end), 50)]
        arrow, found = _ARROW.match(self.bare, self.start, self.end), []
        for start in spans + ([arrow.end()] if arrow else []):
            end = expression_end(self.source, start, self.end)
            text = self.code[start:end].strip(" ()\n")
            kinds = {block[0] for block in around(self.source, start, self.start)}
            if not text or _EMPTY.fullmatch(text) or kinds & {"callback", "function"}:
                continue
            names = re.findall(r"(?<![\w.])[a-z]\w*", text[:200])
            source = text + " ".join(self.origin(name) for name in names if name in self.values)
            if _ROLE_FILTER.search(source) and next(self.visitors_in(start, end), None):
                found.append(Pass.CERTAIN)
                continue
            level = max(self.prove(start, end, True), self.who(start, end))
            for condition, body, _ in self.ifs:  # if (user.isVet) return true
                if body[0] <= start <= body[1]:
                    level = max(level, self.prove(*condition, True))
            found.append(level)
        return min(found, default=Pass.ANYONE)
