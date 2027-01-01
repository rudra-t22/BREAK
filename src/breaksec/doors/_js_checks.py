"""Who gets past the checks in a piece of JavaScript?

The rules of `scan` ask "is there a check for an admin?" and stay quiet when in doubt. `doors` tells
the owner who can open something, so in doubt it must say less. That is why it reads conditions
more strictly:

    if (!user) return ...            whoever comes past this line has an account
    if (!user && !token) return ...  ...or a token: the weaker one of the two counts
    if (a !== b || !user) return ... both had to be false, so the stronger one counts
    if (user) redirect("/home")      proves nothing about the people who come past it

`prove(expression, True)` answers: what do we know about the visitor if this expression is true?
Whenever something looks like a check and BREAK can't follow it, the answer is WEAK: "unsure", with
the reason and its line (`_js_pass.py`). `_js_rules.py` reads conditions about the address, and
`_js_teams.py` knows which team a membership is about.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from functools import cached_property, lru_cache
from itertools import islice

from breaksec.checks.auth._app_kind import packages_in
from breaksec.checks.auth._routes import definitions, split, values_in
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
    Source,
    bound_names,
    imported_file,
    is_code,
    parse,
)
from breaksec.checks.auth._t01_middleware import matcher_covers
from breaksec.doors import _js_address as address
from breaksec.doors import _js_rules as rules
from breaksec.doors import _js_teams as teams
from breaksec.doors._door import Reason, Why
from breaksec.doors._js_address import Visit
from breaksec.doors._js_code import (
    MAX_IFS,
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
from breaksec.doors._js_pass import (
    Pass,
    Proof,
    at_most_weak,
    because,
    both,
    either,
    for_team,
    forged,
    member,
    others,
    reasons,
    way_in,
)
from breaksec.models import Repo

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
_NO_SIGNATURE = re.compile(r"(?i)\balgorithms?\s?:[^}\n]{0,80}[\"'`]none[\"'`]")
_SIGNED = re.compile(  # another company's server signs its messages
    r"\bconstructEvent(?:Async)?\(|\b(?:wh|webhooks?|svix)\w{0,20}\.verify\w{0,20}\("
    r"|\bverify(?:Webhook|Signature|QstashSignature)\w{0,20}\(|\btimingSafeEqual\("
)
_SIGNED_LOGIN = re.compile(r"(?i)cookie|session|user_?id|\bexp(?:ires)?\b|\.split\(\s*[\"']\.")
_SIGNED_MESSAGE = re.compile(r"(?i)webhook|\bx-[\w-]*(?:signature|hmac)|\braw_?body\b")
_COOKIE = re.compile(
    r"\bcookies?\b[^;\n]{0,60}(?:\.get\(|\.\w)|\bgetCookie\(|\breq(?:uest)?\.(?:get|header)\(|\bheaders?\b[^;\n]{0,40}"
    r"(?:\.get\(|\.\w|\[|\()|\bgetRequestHeader\(|\bcookieStore\b|\bBearer\b"
)
_LOGIN_WORD = re.compile(r"(?i)session|token|auth|sid\b|jwt|login|bearer|cookie|\bid\b")
_CLAIMED = re.compile(  # visitors can write anything here
    r"(?i)user_metadata|unsafeMetadata|(?:cookie|header)[^;\n]{0,60}[\"'](?:x-)?(?:user[_-]?(?:id"
    r"|email)|uid|email|role|is_?admin)[\"']|jwt_?Decode|decodeJwt|jwt\.decode|localStorage"
)
# These read a token and don't look at its signature. In these packages, `decode` does the same.
_DECODES = re.compile(r"(?i)jwt_?decode|decode_?jwt|decodeProtectedHeader")
_TOKEN_PACKAGE = re.compile(r"jose|jsonwebtoken|jwt-decode|jwt-simple|jws|njwt|fast-jwt")
_SAME_AS = re.compile(r"[^=(){}]{0,200}=\s*([\w$.]{1,80})\s*;?\s*")  # const open = decodeJwt
_ASYNC = re.compile(  # async function f, const f = async (), const f = cache(async ()
    r"[^({]{0,150}?(?:\b\w*(?:[cC]ache|[mM]emo)\w*\(\s*)?\basync\b"
    r"|[^{;]{0,300}?\)\s*:\s*Promise<"
)
_UNCHECKED = re.compile(r"\batob\(|\bbase64\b|(?i:decode)(?!uri)\w{0,20}\(")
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
    r"|\bclaims\.(?!(?:sub|iss|aud|exp|iat|jti|name|picture|\w*email\w*|\w*id)\b)\w"
    r"|(?<![a-z])(?:is|has)_?(?:super)?(?:admin|staff|moderator|superuser)"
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
# No secret: these keys are put into the code that the browser gets
_PUBLIC_KEY = re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC)_\w+")
# KEY = process.env.KEY ?? "changeme": without the setting, everybody who reads the code knows it
_SPARE_KEY = re.compile(r"\benv\b[\w.\[\]\"']{1,80}\s?(?:\|\||\?\?)\s?[\"'`][^\"'`\n]")
# KEYS = [process.env.KEY, "dev"]: the same in a list, apart from the "," in .split(",")
_SPLITS = re.compile(r"\.\s?(?:split|join)\([^()]{0,40}\)|\benv\[[^\[\]]{0,80}\]")
_SPARE_TEXT = re.compile(r"[\"'`][^\"'`\n]{1,200}[\"'`]")
# Anybody can send the right one of these: no secret, whatever it is compared with
_NO_SECRET = re.compile(
    r"(?i)(?<![a-z])(?:origin|referr?er|host(?:_?name)?|ips?|ip_?addr\w*|remote_?addr\w*|(?:user_?)?name"
    r"|user_?id|country|region|version)(?![a-z])|forwarded|e-?mail|user-?agent"
)
_IS_SECRET = re.compile(r"(?i)key|secret|token|signature|passw|pwd|authorization|bearer|credential")
_DEVELOPMENT = re.compile(r"NODE_ENV|VERCEL_ENV|\.env\.(?:DEV|PROD|MODE)\b")
_FROM_CALLER = re.compile(r"(?i)header|query|body|cookie|auth|token|secret|key|signature|params")
_PASSWORD = re.compile(
    r"(?i)passw|compare(?:Sync)?\(|bcrypt|argon|\bhash|\bpin\b|otp|(?<![dD]e)code\b"
)
_EMPTY = re.compile(r"null|undefined|false|0|\"\"|''|``|-1|\[\]|void 0")
_FIXED = re.compile(
    r"[\"'`][^\"'`$\n]{0,80}[\"'`]|\d{1,9}|true|false|null|undefined"
    r"|\[\s*(?:[\"'][^\"'\n]{0,40}[\"']\s*,?\s*){0,10}\]"
)
_ONLY_NAME = re.compile(r"\s*(\w+)\s*")
_UNREAD = "?"  # a value that is no fixed text
_DEFAULT = re.compile(rf"\b(\w+)(?:\?)?(?:\s*:[^=,]*)?\s*=\s*({_FIXED.pattern}|\{{\s*\}})")
_LITERAL = re.compile(r"[\"'`][^\"'`$]*[\"'`]|\d+")
_ID = re.compile(r"(?:(?<![a-z])(?:id|uid|sub|email|username)|I[dD]|Email|Name)[!)]*$")
_OPERATOR = re.compile(r"[(\[{]|[!=]==?|\s[<>]=?\s|\s(?:in|instanceof)\s")
_PATHNAME = re.compile(r"\b(?:pathname|nextUrl|path)\b|\breq(?:uest)?\.(?:url|originalUrl)\b")
_ROUTE_ENTRY = re.compile(  # jwt(...).unless({ path: [{ url: "/login", methods: ["POST"] }] })
    r"\{\s*url\s*:\s*([^{}\[\],]{1,300}?)\s*(?:,\s*methods\s*:\s*\[([^\[\]]*)\]\s*)?,?\s*\}"
)
_ONLY_PARAMETER = re.compile(r"[^=(]{0,200}=\s*(?:async\s+)?(\w+)\s*=>")
_METHOD = re.compile(r"\s*[\w.]{0,30}\bmethod\s?([!=])==?\s?[\"']([A-Z]+)[\"']\s*")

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
        r"|\bnext\(\s?[\w\"'`]|\breturn\s+(?!next\()\w[\w.]*\("
    ),
}
_FIXED_CHOICE = re.compile(r"\breturn\s+([\w.?!]{1,60}?)\s\?\s")
_SETS_VISITOR = re.compile(  # req.user = ..., c.set("user", ...)
    r"\b(?:req(?:uest)?|res\.locals|ctx|context|c|event\.locals)(?:\.state)?\.(?:user|session|auth"
    r"|account|member|currentUser)(?:\.\w{1,20})?\s?=(?!=)\s*"
    r"|\bc(?:tx|ontext)?\.set\(\s?[\"'](?:user|session|auth|account|member|currentUser)[\"']\s?,\s*"
)
_LETS_IN = re.compile(r"(?<![\w.])next\(\s?\)|\bNextResponse\.next\(|(?<![\w.])next\(\{")
_ASKS_DATA = re.compile(r"\.(?:find|select|delete|update|insert|upsert|create)\w{0,20}\(")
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
_PARAMETERS = re.compile(r"\([^()]{1,300}\)(?=\s*(?::[^=;{}()]{1,80})?=>)|\b\w+(?=\s*=>)")
_CALLBACK = re.compile(r"\(([\w\s,]{1,80})\)\s*(?:=>|\{)")  # (err, user) =>
_KEPT = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*\Z")
_KEYWORD = re.compile(r"async|if|for|while|switch|catch|return|function|await|typeof|new|super")
_ROLE_GUARD = re.compile(
    r"(?:require|ensure|assert|check|verify|enforce|authorize|guard|protect|restrict|only|with|is"
    r"|has)\w{0,30}(?:Admin|Role|Permission|Staff)|^(?:basicAuth|bearerAuth)$"
)
_NAMES_ROLES = re.compile(r"[rR]ole|^(?:allow|only|restrict|permit)")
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
# Middleware from a package that also lets people in who have no login
_FOR_GUESTS_TOO = re.compile(r"credentialsRequired\s*:\s*false|[\"']anonymous[\"']")
_EXCEPT, _UNLESS = re.compile(r"except\s?(?=\()"), re.compile(r"\.unless\s?(?=\()")
_WRAPPER = re.compile(r"(?i)auth|protect|admin|user|action|session|procedure|staff|guard|secure")
_CHAINED = re.compile(r"\bauth\(\)\s*\)?\s*\.\s*(protect|verify\w{1,30})(?=\()")  # auth().protect()
_MIDDLEWARE = re.compile(r"\bmiddleware\s?[:(]\s?(?=\[)")
_CATCH = re.compile(r"\s*catch\s*(?:\([^()]*\))?\s*(?=\{)")
_RETURN = re.compile(r"\breturn\b(?=[\s(!\[{])")
_ARROW = re.compile(r"[^;{}]{0,400}?(?:\{[^{}]*\}[^;{}]{0,100}?)?=>\s*(?![\s{])")
_TABLE = re.compile(r"\W*([A-Za-z_$][\w$]*)\[([^\[\]]{1,80})\]")  # RIGHTS[user.role]
_LIST = re.compile(r"[^=\[\]{}()]{0,200}=\s*\[")  # const staffOnly = [
_OBJECT = re.compile(r"[^={]{0,300}=\s*(?:Object\.freeze\(\s*)?\{")  # const config = {
_FILLED_IN = re.compile(r"\$\{([^{}]{1,200})\}")
_NAME = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]{0,80}")
_NAMES = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]{0,80}(?:\??\.[A-Za-z_$][\w$]{0,80})?")
_QUOTES = "\"'`"
# A switch in the settings of an app
_SWITCH = re.compile(
    r"(?i)(?:demo|guest|dev(?:elopment)?|test|debug|kiosk|preview|maintenance|open)_?mode|is_?(?:dev|demo"
    r"|local|test)(?:elopment)?\b|(?:skip|bypass|disable|no|without|enforce|allow|enable|require)_?"
    r"(?:auth|login|anonymous|guest)|auth_?(?:disabled|enabled|off|required|optional)|guests?_?(?:allowed"
    r"|enabled)|\b(?:config|settings|flags|options)\.\w*(?:demo|guest|anonym|auth|dev)"
)
_ASSIGNED = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{(?:[^{}]|\{[^{}]{0,200}\}){0,500}\}|\[[^\[\]]{0,200}\])"
    r"(?:\s?:[^=\n;]{0,200})?\s?=(?![=>])\s*|(?<![\w.$?])(\w{1,80})\s=\s(?![=>])"
)
_FILLED_UP = re.compile(r"(?<![\w.$])(\w{1,80})\s?(?:\?\?|\|\|)=\s*")
_INSTEAD = re.compile(r"\.\s?catch\(\s*\(?\w{0,40}\)?\s*=>\s*")  # getUser().catch(() => GUEST)
_AWAIT = re.compile(r"[\s(!]*(?:await\s+)?[\s(]*(?:(?:Number|String|Boolean)\()?(?:await\s+)?")
_GUEST_FLAG = re.compile(r"(?i)anonymous|guest")
_GUEST = re.compile(r"(?i)(?:^|[._])(?:demo|guest|dev|fake|mock|test|anon|dummy|local)"
                    r"|(?:Demo|Guest|Dev|Fake|Mock|Anonymous)(?:User|Session|Account)")  # fmt: skip
_FIXED_PERSON = re.compile(r"\{[^{}]{0,300}\b(?:id|uid|sub|userId|email|role|name|user)\s*:")
_CAST = re.compile(  # getUser() as Member | null
    r"\sas\s+(?:unknown\s+as\s+)?[\w.]{1,80}(?:<[\w.<>,| ]{0,80}>)?(?:\s*\|\s*\w{1,80}){0,5}\s*$"
)
_WAITED_FOR = re.compile(  # also `await getAuth().`, and one of several in Promise.all([
    r"\bawait[\s(]*(?:[\w$]{1,60}(?:\(\))?\.){0,4}\Z|\bPromise\.\w+\(\s*\[[^\[\]]*\Z"
)
_AWAITS_NAME = re.compile(r"await\s+([\w$]+)\s*$")
# The packages' own functions that give back a promise
_ASYNC_CHECK = re.compile(
    r"\b(?:getServerSession|jwtVerify|jwtDecrypt|verifyIdToken|verifySessionCookie|unsealData|getToken"
    r"|getIronSession|currentUser|auth\.getUser|api\.getSession)\s?(?=\()"
)
_WAITS_FOR_ALL = re.compile(r"await\s+Promise\.all\(\s*\[")
_CHOSEN = re.compile(r"\s\?\s")
_GETS = re.compile(r"([\w$.]+(?:\(\))?)\)?[?!]?\.get\(")
_COOKIE_JAR = re.compile(r"(?i)cookie|header|searchParams")
_KEY_SENT = re.compile(  # req.get("x-api-key"), headers.authorization, c.req.header("x-key")
    r"(?i)headers?\b|\breq(?:uest)?\.(?:get|query|body)\b|\bcookies?\b|authorization"
)
# Tables, lists and maps of the people in a team, board or project
_MEMBER_WORD = (
    r"(?i:\w{0,30}(?:member(?:ship)?s?(?:ids?)?|collaborators?(?:ids?)?|participants?(?:ids?)?|editors"
    r"|viewers|teamrole|userrole)|\w{0,20}(?:user|project|team|org)_(?:users|roles|access))"
)
_MEMBERS = re.compile(
    rf"\.{_MEMBER_WORD}\.(?:find|count|get)|(?:from|collection|join|FROM|JOIN)(?:\(\s*[\"'`]?|\s+\"?)"
    rf"{_MEMBER_WORD}\b|\b{_MEMBER_WORD}\.(?:find|count|exists|get)\w*\("
)
_MEMBER_LIST = re.compile(rf"(?:^|\.){_MEMBER_WORD}(?:\.(?:map|filter)\(.*)?$")
_BY_KEY = re.compile(
    r"([\w$.?!]*(?i:roles|members|permissions|collaborators|participants|access)\w{0,10}[?!]?\.?)"
    r"\[([^\[\]]{1,100})\](?:\??\.\w{1,20})?"
)
_MANY = re.compile(
    r"\.(?:findMany|findAll|find|select|query|execute|all|toArray|from|collection)\(|\$queryRaw"
)
_ONE = re.compile(
    r"\.(?:single|maybeSingle|first|one|oneOrNone|executeTakeFirst|findFirst|findOne|findUnique)\w*\("
    r"|\.(?:length|rowCount)\b|\[0\]|\bone\w*[<(]"
)
_WRITES = re.compile(r"(?i)\.(?:create|insert|upsert|update|delete|add|set)\w*\(|insert into")
_INVITED_BY = re.compile(r"(?i)by(?:_?(?:user)?_?id)?[\"'`]?\s*(?:[:,=(]\s*)+$")
_PERSON_KEY = re.compile(
    r"(?i)user|account|person|member|clerk|auth|email|uid|sub$|^_?id$|owner|status|role|state"
)
# teamId: x, { teamId, userId }, eq(members.teamId, x), .eq("team_id", x)
_KEY_VALUE = re.compile(
    r"[{,(\s](\w{1,40}(?:Id|_id|ID|Slug|_slug))\s*(?::|[,}])|\.(\w{1,40}(?:Id|_id|ID))\s*,"
    r"|\(\s*[\"'](\w{1,40}(?:Id|_id|ID))[\"']\s*,(?:\s*[\"']==[\"']\s*,)?"
)
_SQL_KEY = re.compile(r"\b(\w{1,40}_?(?:id|slug))\"?\s*=\s*(?:\$\d|\?)", re.I)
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
# prisma.apiKey.findUnique({ where: { hash } }): whoever sends it got it from the app
_STORED_SESSION = re.compile(r"[\"'`](?:sess|sid)\w*:")  # redis.get(`sess:${sid}`)
_KEY_TABLE = re.compile(r"(?i)[\"'`. ]\w{0,20}(?:api|access|machine|service|device)_?keys?\b")
_PEOPLE = re.compile(
    r"(?i)[\"'`. ](?:\w{0,20}_)?(?:users?|profiles?|accounts?|sessions?|members?|\w{0,20}roles?"
    r"|customers?|staff|admins?|people|persons?|players?|clients?|owners?)\b"
)

_NO_VISIT = Visit()
MAX_LOOKS = 400  # in one function; these only matter in hostile files
MAX_DEEP = 40  # questions that lead to questions
MAX_STEPS = 1_000_000  # for a whole repo
MAX_READ = 10_000_000  # letters of code, for a whole repo. Real apps need 20,000


class Checks:
    """Answers questions about the checks in one repo, and remembers the answers."""

    def __init__(self, repo: Repo) -> None:
        self.repo, self.steps, self.deep, self.read = repo, 0, 0, 0
        packages = {
            name
            for path, text in repo.files.items()
            if path.rpartition("/")[2] == "package.json"
            for name in packages_in(text)
        }
        # Express cuts the address in req.path. If there is another server too, we can't tell.
        self.only_express = "express" in packages and not packages & {"fastify", "hono", "koa"}
        self.asked_address = False  # did a check look at the address or the method?
        # Express opens /Admin and /admin/ for the route /admin. Hono and Fastify don't, but they
        # read %61 as "a". And in Hono, request.url is the whole address, with https://
        servers = packages & {"fastify", "hono"}
        self.ignores_case = "express" in packages or not servers
        self.decodes, self.whole_url = bool(servers), "hono" in packages
        self.reader = address.Reader()
        self._rules: dict[tuple, tuple[bool, rules.Rule | None]] = {}
        self._guards: dict[tuple, Proof] = {}
        self._scopes: dict[tuple, Scope] = {}
        names: set[str] = set()
        for path, text in repo.files.items():
            if is_code(path) and re.search(r"(?i)cookie|session|token|jwt", text):
                found = islice(_REMEMBERED.finditer(text), 50)
                names.update(next(filter(None, m.groups())) for m in found)
        self._async: dict[Place, bool] = {}
        own = "|".join(sorted(n for n in names if not _NOT_A_VISITOR.fullmatch(n))[:200]) or r"\b\B"
        self.visitor = re.compile(
            rf"{_VISITOR}|\b(?:req(?:uest)?|res\.locals|ctx|context|c\.var)[?!]?\.(?:{own})\b"
            rf"|\bc(?:tx|ontext)?\.get\(\s?[\"'](?:{own})[\"']"
        )
        self.remembers = re.compile(  # req.member = ..., c.set("member", ...)
            rf"\b(?:req(?:uest)?|res\.locals|ctx|context)\.(?:{own})\s?=(?!=)\s*"
            rf"|\bc(?:tx|ontext)?\.set\(\s?[\"'](?:{own})[\"']\s?,\s*"
        )

    def scope(
        self, place: Place, given: frozenset[str] = frozenset(), visit: Visit = _NO_VISIT
    ) -> Scope:
        key = place, given, visit
        if key not in self._scopes:
            self.read += place[2] - place[1]
            self._scopes[key] = Scope(self, place, given, visit)
        return self._scopes[key]

    def wall(
        self,
        place: Place,
        mode: str = "handler",
        visit: Visit = _NO_VISIT,
        skip: tuple[Span, ...] = (),
        given: frozenset[str] = frozenset(),
    ) -> Proof:
        """What everyone who comes to the end of this code has in common.

        mode "handler": a `return` keeps people out. "guard": the code is middleware, so it has to
        answer. "helper": the code that calls it goes on, unless the helper throws.
        """
        scope = self.scope(place, given, visit)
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

    def only_decodes(self, path: str, name: str, deep: int = 0) -> bool:
        """Does this function read a token without a check, also under another name?"""
        source = parse(self.repo.files[path])
        root, _, last = name.replace("?", "").replace("!", "").partition(".")
        original, package = source.imports.get(root, ("", ""))
        if _TOKEN_PACKAGE.fullmatch(package):
            called = last or original
            return bool(_DECODES.fullmatch(called)) or called == "decode" or "decode" in package
        places = self.declared(path, name)[:1]
        if not places:
            return bool(_DECODES.fullmatch(last or root)) or name == "jwt.decode"
        for file, start, end in places if deep < 3 else ():
            other = parse(self.repo.files[file])
            if same := _SAME_AS.fullmatch(other.bare, start, end):
                return same[1] != name and self.only_decodes(file, same[1], deep + 1)
            scope = self.scope(places[0])
            found = scope.only_answer()
            call = _CALL.match(other.bare, found[0], found[1]) if found else None
            if call and call[1]:  # const peek = (token) => jwt.decode(token)
                return self.only_decodes(file, call[1], deep + 1)
        return False

    def rule(self, scope: Scope, start: int, end: int) -> tuple[bool, rules.Rule | None]:
        """(is this condition about the address, what it says). None: BREAK can't read it."""
        key = scope.path, scope.start, start, end, scope.given
        if key not in self._rules:
            text = scope.code[start:end]
            names = {name[0] for name in islice(_NAME.finditer(scope.bare, start, end), 30)}
            found = rules.read(scope, start, end)
            about = found or _PATHNAME.search(text)
            about = about or any(rules.address_of(scope, name) for name in names)
            self._rules[key] = bool(about), found
        return self._rules[key]

    def is_async(self, place: Place) -> bool:
        """Does this function give back a promise?"""
        if place not in self._async:
            self._async[place] = False  # in case two functions call each other
            file, start, end = place
            bare = parse(self.repo.files[file]).bare
            found = bool(_ASYNC.match(bare, start, end))
            if not found and self.deep < MAX_DEEP:  # function current() { return getUser(); }
                self.deep += 1
                scope = self.scope(place)
                answer = scope.only_answer()
                found = bool(answer) and scope.is_promise(*answer, returned=True)
                self.deep -= 1
            self._async[place] = found
        return self._async[place]

    def by_name(self, name: str, text: str, seen: Proof | None = None) -> Proof:
        """Judge a guard by its name, and by what BREAK saw in its code (None: no code).
        `text` is the whole call."""
        last, level = name.rpartition(".")[2], Pass.ANYONE
        if _FOR_GUESTS_TOO.search(text):
            return Pass.ANYONE
        if last == "protect" and re.search(r"(?i)auth", name):  # Clerk
            level = Pass.CERTAIN if re.search(r"role|permission", text) else Pass.ACCOUNT
        elif not re.search(r"(?i)limit|logger|cors|pars|error|token(?:izer|s$)", last):
            is_guard = _LOGIN_GUARD.search(last) or name == "passport.authenticate"
            level = Pass.CERTAIN if _ROLE_GUARD.search(last) else Pass(2 * bool(is_guard))
        given = text.partition("(")[2][:200]
        roles = re.findall(r"[\"'`]\w+[\"'`]", given)
        roles += [f'"{role}"' for role in re.findall(r"\b[A-Z]\w*\.(\w+)", given)]  # Role.USER
        certain = (seen or level) == Pass.CERTAIN or others(seen or level) == Pass.CERTAIN
        # requireRole("member", "vet"): one of them is enough. In can("user", "delete") it isn't.
        enough = any if _NAMES_ROLES.search(last) else all
        if certain and roles and enough(map(_EVERYONES_ROLE.fullmatch, roles)):
            return way_in(Pass.ACCOUNT, *seen.why) if seen and others(seen) else Pass.ACCOUNT
        if seen == Pass.ANYONE:  # it is called requireUser: better unsure than "everyone"
            return min(level, Pass.WEAK)
        return level if seen is None else seen

    def guard(self, path: str, start: int, end: int, visit: Visit = _NO_VISIT) -> Proof:
        """One middleware: requireLogin, requireRole("vet"), (req, res, next) => ..."""
        key = path, start, end
        if key not in self._guards:  # many routes share a guard, and few guards read the address
            before, self.asked_address = self.asked_address, False
            found = self._guard(*key, _NO_VISIT)
            self._guards[key] = None if self.asked_address else found
            self.asked_address = before
        found = self._guards[key]
        if found is None:
            self.asked_address = True
            return self._guard(*key, visit)
        return found

    def _guard(self, path: str, start: int, end: int, visit: Visit) -> Proof:
        source = parse(self.repo.files[path])
        start += 3 * source.bare.startswith("...", start)  # ...staffOnly
        name = re.match(r"(?!async\b|function\b|\w+\s*=>)[\w$.]+", source.bare[start:end])
        if not name:
            return self.wall((path, start, end), "guard", visit)
        line = source.line(start)
        scope = self.scope((path, start, end), visit=visit)
        spared = _EXCEPT.match(source.bare, start, end) or _UNLESS.search(source.bare, start, end)
        if spared:  # except("/login", requireUser), jwt(...).unless({ path: [...] })
            self.asked_address = True
            opener = source.bare.find("(", spared.start())
            parts = split(source, opener)
            wraps = spared[0].startswith("except")
            listed = parts[:1] if wraps else parts
            spares = scope.spares(listed, wraps)
            if spares:
                return Pass.ANYONE
            inside = parts[1:] if wraps else [(start, spared.start())]
            level = both(*(self.guard(path, a, b, visit) for a, b in inside))
            why = Why(Reason.ADDRESS, path, line, name[0])
            return at_most_weak(level, why) if spares is None else level
        if name[0] in ("every", "some") and source.bare[start + len(name[0])] == "(":  # Hono
            parts = split(source, start + len(name[0]))
            levels = [self.guard(path, a, b, visit) for a, b in parts]
            return both(*levels) if name[0] == "every" else either(*levels)
        given = scope.given_to
        places, (root, _, last) = self.declared(path, name[0]), name[0].partition(".")
        for file, a, b in self.declared(path, root) if last and not places else ():
            # auth = { required: jwt({ ... }) }
            made = re.compile(rf"\b{re.escape(last)}\s*:\s*(\w+)\(([^()]{{0,500}})")
            if found := made.search(parse(self.repo.files[file]).code, a, b):
                return self.by_name(found[1], found[0])
        for file, a, b in places[:1]:  # const staffOnly = [signedIn, isStaff]
            other = parse(self.repo.files[file])
            if (listed := _LIST.match(other.bare, a, b)) and self.deep < MAX_DEEP:
                self.deep += 1
                parts = split(other, listed.end() - 1)
                level = both(*(self.guard(file, *part, visit) for part in parts))
                self.deep -= 1
                return level
        seen = max(
            (self.wall(place, "guard", visit, given=given(start, end, place)) for place in places),
            default=None,
        )
        why = Why(Reason.CHECK, path, line, name[0])
        if seen is None and own_code(self.repo, path, name[0]):
            seen = Pass.ANYONE  # its code can't be found, so its name alone says "not sure"
            why = Why(Reason.MISSING, path, line, name[0])
        elif places:
            file, at, _ = places[0]
            why = Why(Reason.CHECK, file, parse(self.repo.files[file]).line(at), name[0])
        return because(self.by_name(name[0], source.code[start:end], seen), why)


def _defaults(parameter: str, known: set[str]) -> set[str]:
    """What a parameter is if the caller leaves it out: `{ open = false }`, or `role = "mate"`"""
    found = {name: value for name, value in _DEFAULT.findall(parameter) if name not in known}
    if parameter.startswith("{"):
        inside = parameter[1:].partition("}")[0]
        plain = [w[1] for w in map(_ONLY_NAME.fullmatch, inside.split(",")) if w]
        found.update({name: "undefined" for name in plain if name not in known})
        return {f"{name}={value}" for name, value in found.items() if value[0] != "{"}
    if (name := re.match(r"\w+", parameter)) and "=" not in parameter:
        return {f"{name[0]}=undefined"}
    return {f"{n}.*=" if v[0] == "{" else f"{n}={v}" for n, v in found.items()}


# Middleware that looks at the address is judged for each door, but these answers stay the same.
_first_change = lru_cache(maxsize=5_000)(first_change)


@lru_cache(maxsize=50_000)
def _depends(source: Source, start: int, end: int, at: int) -> list[tuple[Span, bool]]:
    """The conditions without braces around a line: [(condition, the value it must have)]."""
    found = []
    for condition, body, _ in ifs(source, start, end):
        if body[0] <= at < body[1] and source.bare[body[0]] != "{":
            found.append((condition, True))
    for condition, body, other in elses(source, start, end):
        if other[0] <= at < other[1] and source.bare[other[0]] != "{":
            if not _THROWS.search(own_text(source, body)):
                found.append((condition, False))
    return [*found, *choices(source, at, start)]


@lru_cache(maxsize=50_000)
def _in_condition(source: Source, start: int, end: int, at: int) -> bool:
    return any(a <= at < b for (a, b), _, _ in ifs(source, start, end))


class Scope:
    """One function: what its names stand for, what its conditions prove, and whom it stops."""

    def __init__(self, checks: Checks, place: Place, given: frozenset[str], visit: Visit) -> None:
        # The parameters that hold the visitor, "!name" for what the caller of the app sent, and
        # name="lead" for a fixed text or number
        self.checks, self.given = checks, given
        self.visit = visit  # for middleware: the door that we look at
        fixed = {g.partition("=")[0]: g.partition("=")[2] for g in given if "=" in g}
        self.path, self.start, self.end = place
        self.source = parse(checks.repo.files[self.path])
        self.code, self.bare = self.source.code, self.source.bare
        self.ifs = ifs(self.source, self.start, self.end)
        self.elses = elses(self.source, self.start, self.end)
        self.values: dict[str, tuple[int, str]] = {}  # name -> (its value, all names on the left)
        self.later: dict[str, list[int]] = {}  # name -> the values that it gets after that
        for match in islice(_ASSIGNED.finditer(self.code, self.start, self.end), MAX_LOOKS):
            for name in bound_names(match[1] or match[2]):
                known = self.values.get(name)  # let user = null; user = await getUser()
                if not known or _EMPTY.match(self.code, known[0]):
                    self.values[name] = match.end(), match[1] or match[2]
                else:
                    self.later.setdefault(name, []).append(match.end())
            waits = _WAITS_FOR_ALL.match(self.bare, match.end()) if match[1] else None
            if waits and match[1][0] == "[":  # const [me, crate] = await Promise.all([a(), b()])
                asked = split(self.source, waits.end() - 1)
                for name, (at, _) in zip(match[1].strip("[]").split(","), asked, strict=False):
                    if name.strip() in self.values:
                        self.values[name.strip()] = at, name.strip()
        for match in islice(_FILLED_UP.finditer(self.code, self.start, self.end), MAX_LOOKS):
            self.later.setdefault(match[1], []).append(match.end())  # user ??= GUEST
        for name in {name.partition(".")[0] for name in fixed}:
            # function needs(role = "mate"): this is no new value inside the function
            header = self.source.pairs.get(self.bare.find("(", self.start, self.end), self.start)
            if name in self.values and self.values[name][0] < header:
                del self.values[name]
        # Not if the name gets another value here
        self.texts = {name: text for name, text in fixed.items() if not self._is_new(name)}
        self._known: dict[tuple, Proof] = {}
        self._waited: set[int] = set()  # `getUser()` in: const asked = getUser(); await asked
        self._open: list[Why] = []  # for _with_ways()
        self._asked: set[tuple] = set()  # what depends on the address of the door
        self._calls: list[tuple[str, int, int]] | None = None
        self.names: dict[str, str] = {}  # for _js_teams.py: what the values are called

    @cached_property
    def spans(self) -> list[tuple[str, Span]]:
        """Each name with the place of its value"""
        return [(name, value) for name in self.values if (value := self.value(name))]

    @cached_property
    def parameters(self) -> set[str]:
        """The words between the brackets of this function, and of those inside it"""
        opener = self.bare.find("(", self.start, self.end)
        closer = self.source.pairs.get(opener, opener)
        is_function = re.match(
            r"\)\s*(?::[^;(){}]{1,200})?(?:=>|\{)", self.bare[closer : closer + 250]
        )
        texts = [self.bare[opener:closer][:2000]] if is_function else []
        texts += [m[0] for m in islice(_PARAMETERS.finditer(self.bare, self.start, self.end), 500)]
        return {word for text in texts for word in re.findall(r"[A-Za-z_$][\w$]*", text)}

    def _is_new(self, name: str) -> bool:
        root = re.escape(name.partition(".")[0])
        header = self.source.pairs.get(self.bare.find("(", self.start, self.end), self.start)
        inner = re.compile(rf"(?<![\w.$]){root}\s*(?:=>|=(?![=>])|\)\s*=>)")
        return bool(root in self.values or inner.search(self.bare, header + 1, self.end))

    def fixed(self, text: str) -> str | None:
        """The value of a parameter that the caller fixed, such as minimum or options.role"""
        name = text.replace("?", "").replace("!", "").strip()
        if name in self.texts:
            return None if self.texts[name] == _UNREAD else self.texts[name]
        root, _, field = name.partition(".")
        if field == "length" and self.texts.get(root, "")[:1] == "[":
            return "0" if self.texts[root] == "[]" else "1"
        # f({ role: "mate" }) has no options.open
        return "undefined" if field.isidentifier() and f"{root}.*" in self.texts else None

    def once(self, key: tuple, work: Callable[[], Proof]) -> Proof:
        """Do this work once, and remember the answer."""
        checks = self.checks
        if key in self._known:
            checks.asked_address |= key in self._asked
        else:
            self._known[key] = Pass.ANYONE  # in case two helpers call each other
            checks.steps += 1
            if checks.steps > MAX_STEPS or checks.read > MAX_READ:
                # BREAK gave up, so it must not say "everyone"
                self._known[key] = because(Pass.WEAK, self.why(Reason.TOO_MUCH, self.start))
            elif checks.deep < MAX_DEEP:
                before, checks.asked_address = checks.asked_address, False
                checks.deep += 1
                self._known[key] = work()
                checks.deep -= 1
                if checks.asked_address:
                    self._asked.add(key)
                checks.asked_address |= before
        return self._known[key]

    def why(self, reason: Reason, at: int, name: str = "") -> Why:
        return Why(reason, self.path, self.source.line(at), name)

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
        if (fixed := self.fixed(name)) is not None:
            return fixed
        if name.isidentifier() and (places := self.checks.declared(self.path, name)):
            file, start, end = places[0]
            return parse(self.checks.repo.files[file]).code[start : min(end, start + 2000)]
        return self._setting(name) or text

    def _setting(self, name: str) -> str:
        """The value of `config.key` in `const config = { key: process.env.KEY }`, or "" """
        root, _, field = name.replace("?", "").replace("!", "").partition(".")
        if not field.isidentifier() or root in self.values or not root.isidentifier():
            return ""
        for file, start, end in self.checks.declared(self.path, root)[:1]:
            source = parse(self.checks.repo.files[file])
            opener = _OBJECT.match(source.bare, start, end)
            values = values_in(source, opener.end() - 1) if opener else {}
            if field in values:
                return source.code[slice(*values[field])][:500]
        return ""

    def _root(self, text: str) -> str:
        """Where a value comes from: for `user.role`, the value of `user`"""
        root = re.match(r"\W*(\w+)", text)
        return self.origin(root[1]) if root else ""

    def is_promise(self, start: int, end: int, returned: bool = False) -> bool:
        """`getUser()` without await, or a name for it. An `if` finds that it is always true."""
        bare = self.bare
        while start < end and bare[start].isspace():
            start += 1
        while end > start and bare[end - 1].isspace():
            end -= 1
        if start < end and bare[start] == "(" and self.source.pairs.get(start) == end - 1:
            return self.is_promise(start + 1, end - 1, returned)
        cast = _CAST.search(bare, start, end)
        end = cast.start() if cast else end
        before_it = bare[max(start - 200, 0) : start]
        if _WAITED_FOR.search(before_it):
            return False
        if name := re.compile(r"[\w$]+").fullmatch(bare, start, end):
            value = self.value(name[0])
            if not value or value[0] <= start < value[1] or name[0] in self.later:
                return False
            if self.values[name[0]][1][0] in "{[":
                return False
            key = "promise", *value
            return bool(self.once(key, lambda: Pass(self.is_promise(*value))))
        if not returned and re.search(r"(?:\breturn|=>)[\s(]*\Z", before_it):  # the caller waits
            if not re.match(r"[\s)]*(?:&&|\|\||\?)", bare[end : end + 20]):
                return False
        call, pairs = _CALL.match(bare, start, end), self.source.pairs
        places = self.checks.declared(self.path, call[1]) if call and call[1] else []
        if not places:
            known = islice(_ASYNC_CHECK.finditer(bare, start, end), 5)
            return not bare.startswith("await", start) and any(
                pairs.get(m.end()) == end - 1 for m in known
            )
        if self.source.pairs.get(call.end()) != end - 1:
            return False
        return all(map(self.checks.is_async, places))

    def _waits_for(self, start: int, end: int) -> None:
        """`await asked`, where asked = getUser()"""
        name = _AWAITS_NAME.match(self.bare, start, end)
        if name and (value := self.value(name[1])):
            self._waited.add(value[0])

    # --- What an expression proves ---

    def prove(self, start: int, end: int, want: bool) -> Proof:
        while start < end and self.bare[start].isspace():
            start += 1
        while end > start and self.bare[end - 1].isspace():
            end -= 1
        if start >= end:
            return Pass.ANYONE
        why = self.why(Reason.PERMISSION, start)
        return self.once((start, end, want), lambda: because(self._prove(start, end, want), why))

    def _prove(self, start: int, end: int, want: bool) -> Proof:
        bare, source, text = self.bare, self.source, self.code[start:end]
        if bare[start] == "(" and source.pairs.get(start) == end - 1:
            return self.prove(start + 1, end - 1, want)
        if self.checks.rule(self, start, end)[1]:  # a list of public addresses, also with ||
            says = self._address(start, end)[1]
            return Pass.ANYONE if says is None or says is want else Pass.NOBODY
        for operator, all_needed in (("||", not want), ("&&", want), ("??", not want)):
            found = split_on(source, start, end, operator)
            if len(found) > 1:
                levels = [self.prove(*part, want) for part in found]
                return both(*levels) if all_needed else self._one_of(found, levels, want)
        if halves := self._halves(start, end):  # DEMO ? DEMO_USER : await getUser()
            asked = start, halves[0][0] - 2
            levels = [self.prove(*half, want) for half in halves]
            if self.is_setting(*asked) or want and any(self.is_made_up(*h) for h in halves):
                return self._one_of(halves, levels, want, self.is_setting(*asked))
            ways = [both(self.prove(*asked, n == 0), level) for n, level in enumerate(levels)]
            return either(*ways)
        if bare[start] == "!" and bare[start + 1] != "=":
            return self.prove(start + 1, end, not want)
        for word in ("await ", "Boolean"):
            if bare.startswith(word, start):
                self._waits_for(start, end)
                return self.prove(start + len(word), end, want)
        if (value := self.fixed(text)) is not None:  # "" and 0 are false, but [] is true
            is_true = value == "[]" or not _EMPTY.fullmatch(value)
            return Pass.ANYONE if is_true is want else Pass.NOBODY
        method = _METHOD.fullmatch(text)
        if method:
            self.checks.asked_address = True
        if method and self.visit.method and not re.search("OPTIONS|HEAD", text):
            is_true = (method[2] == self.visit.method) == (method[1] == "=")
            return Pass.ANYONE if is_true is want else Pass.NOBODY
        if text == "true":
            return Pass.ANYONE if want else Pass.NOBODY
        never = _EMPTY.fullmatch(text) or method and re.search("OPTIONS|HEAD", text)
        if never:  # `user.isAdmin ?? false`: false is never true. And OPTIONS is no real visit.
            return Pass.NOBODY if want else Pass.ANYONE
        about_address, says = self._address(start, end)
        if about_address:
            return Pass.ANYONE if says is None or says is want else Pass.NOBODY
        at = start
        while match := _OPERATOR.search(bare, at, end):
            if match[0] in "([{":
                at = max(source.pairs.get(match.start(), at) + 1, match.end())
                continue
            left, right, sign = (start, match.start()), (match.end(), end), match[0].strip()
            if sign[0] in "=!":
                equal = (sign[0] == "=") == want
                return self._with_ways(self._compared, left, right, equal)
            result = self.value(self.code[slice(*(right if sign == "in" else left))].strip())
            if sign[0] == "i":  # access instanceof Response, "error" in access
                is_error = re.search(r"instanceof\s+Response|error|refus|response", text)
                fails = result and is_error and not want
                return self._field(result, "error", False) if fails else Pass.ANYONE
            if sign == ">" and _EMPTY.fullmatch(self.code[slice(*right)].strip()):
                return self.prove(*left, want)  # rows.length > 0
            return self._with_ways(self._ranked, left, right, sign, want)
        return self._term(start, end, want)

    def _halves(self, start: int, end: int) -> list[Span]:
        """a and b in `x ? a : b`. Not the `?` inside the brackets of a call."""
        chosen = _CHOSEN.search(self.bare, start, end)
        if not chosen or split_on(self.source, start, end, chosen[0])[0][1] != chosen.start():
            return []
        halves = split_on(self.source, chosen.end(), end, ":")
        return halves if len(halves) == 2 else []

    def _one_of(
        self, parts: list[Span], levels: list[Proof], want: bool, by_setting: bool = False
    ) -> Proof:
        """One of these is true: the easiest one counts. `if (!DEMO && !user) throw ...` stops
        nobody while DEMO is on: a second way in, next to the login. So is `user ?? GUEST`."""
        settings = [
            n
            for n, part in enumerate(parts)
            if levels[n] < Pass.ACCOUNT
            and not others(levels[n])
            and not (want and _EMPTY.fullmatch(self.code[slice(*part)].strip()))
            and (by_setting or self.is_setting(*part) or want and self.is_made_up(*part))
        ]
        rest = either(*(level for n, level in enumerate(levels) if n not in settings))
        if not settings or len(settings) == len(parts) or rest == Pass.ANYONE:
            return either(*levels)
        return way_in(rest, *(self.why(Reason.WAY_IN, parts[n][0]) for n in settings))

    def is_setting(self, start: int, end: int) -> bool:
        """Does a setting of the app decide this, such as DEMO_MODE, and nothing else?"""
        if self.checks.rule(self, start, end)[1]:
            return False  # all of it is about the address
        names = [match[0] for match in islice(_NAMES.finditer(self.bare, start, end), 10)]
        texts = [self.code[start:end], *(self.origin(name)[:300] for name in names)]
        if next(self.visitors_in(start, end), None):
            return False
        return any(_ENV.search(t) or _DEVELOPMENT.search(t) for t in texts) or any(
            map(_SWITCH.search, names)
        )

    def _address(self, start: int, end: int) -> tuple[bool, bool | None]:
        """(is this about the address, is it true for this door). None if BREAK can't tell: one
        part of a condition or a list that it can't read is enough for that."""
        about, rule = self.checks.rule(self, start, end)
        if not about:
            return False, None
        self.checks.asked_address = True
        if not self.visit.url:
            return True, None
        found = self._holds(rule) if rule else self._helper_covers(start, end)
        return True, found if found is None or not rule else found != rule.negated

    def _holds(self, rule: rules.Rule) -> bool | None:
        """Does this rule count for the door that we look at, however its address is written?"""
        visit, checks = self.visit, self.checks
        kind, query = set(rule.kind.split()), "query" in rule.kind
        if rules.UNREAD in kind or query and (visit.next or checks.whole_url):
            return None
        urls = {visit.url}
        if visit.next:  # [locale]/admin is /en/admin
            urls.add(re.sub(r"^/\[[^/]*\]", "", visit.url) or "/")
        elif "rest" in kind and checks.ignores_case:
            # Express: req.path leaves out the part where the router is mounted. Others don't.
            urls = {visit.seen} if checks.only_express else {visit.url, visit.seen}
        if None in urls:
            return None
        if rule.kind == rules.MATCHER:
            covers = [
                matcher_covers(e.pattern, u) if e else None for e in rule.entries for u in urls
            ]
            return address.together(covers)
        answers = {address.together(self._covers(rule, url, kind, query)) for url in urls}
        return answers.pop() if len(answers) == 1 else None

    def _covers(self, rule: rules.Rule, url: str, kind: set[str], query: bool) -> list[bool | None]:
        visit, checks = self.visit, self.checks
        ways = [url]
        if not visit.plain and not visit.next:
            raw = checks.decodes and (query or "url" in kind)
            ways = address.spellings(url, checks.ignores_case, raw)
        if "lower" in kind:
            ways = list(dict.fromkeys(way.lower() for way in ways))
        query = query and not visit.plain
        return [checks.reader.covers(e, ways, query) if e else None for e in rule.entries]

    def spares(self, parts: list[Span], is_list: bool) -> bool | None:
        """Is this door in except("/login", ...) or .unless({ path: ["/login"] })?"""
        url, method = self.visit.url, self.visit.method
        if not url or not parts:
            return None
        listed = parts[0]
        if not is_list:
            values = values_in(self.source, listed[0]) if self.bare[listed[0]] == "{" else {}
            if set(values) != {"path"}:
                return None
            listed = values["path"]
        answers: list[bool | None] = []
        for code in rules.listed(self, *listed):
            methods = ""
            if route := _ROUTE_ENTRY.fullmatch(code):
                code, methods = route[1], route[2] or ""
            text, pattern = address.text_in(code), address.pattern_in(code)
            if methods and method and method not in re.findall(r"[A-Z]+", methods):
                answers.append(False)
            elif pattern:
                answers.append(self.checks.reader.fits(*pattern, url))
            else:
                answers.append(None if text is None else address.equals(url, text))
        return address.together(answers)

    def _helper_covers(self, start: int, end: int) -> bool | None:
        """isPublic(req.path), where isPublic is a short function of this app"""
        call = _CALL.match(self.bare, start, end)
        places = self.checks.declared(self.path, call[1]) if call and call[1] else []
        if len(places) != 1 or self.source.pairs.get(call.end()) != end - 1:
            return None
        file, begin, stop = places[0]
        if file == self.path and begin <= self.start < stop:
            return None
        other = parse(self.checks.repo.files[file])
        only = _ONLY_PARAMETER.match(other.bare, begin, stop)  # (p) => and p =>
        names = [only.span(1)] if only else split(other, other.bare.find("(", begin, stop))
        given = set()
        for value, name in zip(split(self.source, call.end()), names, strict=False):
            kind = rules.address_of(self, self.code[slice(*value)])
            word = re.match(r"\w+", other.code[slice(*name)])
            if kind and word:
                given.add(f"@{word[0]}:{kind}")
        helper = self.checks.scope(places[0], frozenset(given), self.visit)
        found = helper.only_answer()
        if not found:
            return None  # it does more than one thing
        truth, lie = (helper.prove(*found, want) for want in (True, False))
        if Pass.NOBODY in (truth, lie) and truth != lie:
            return lie == Pass.NOBODY
        return None

    def only_answer(self) -> Span | None:
        """The one thing that this function returns, if it does nothing else"""
        returns = [m.end() for m in islice(_RETURN.finditer(self.bare, self.start, self.end), 3)]
        arrow = _ARROW.match(self.bare, self.start, self.end)
        starts = returns or ([arrow.end()] if arrow else [])
        if len(starts) != 1 or self.ifs:
            return None
        return starts[0], expression_end(self.source, starts[0], self.end)

    def _ranked(self, left: Span, right: Span, sign: str, want: bool) -> Proof:
        """RANK[user.role] < RANK[minimum]: is the visitor's role high enough?"""
        if sign[0] == ">":  # a > b is b < a
            left, right = right, left
        # Now it says left < right or left <= right. Who comes past has the higher side.
        higher, lower = (right, left) if want else (left, right)
        text, needed = self.code[slice(*higher)], self.code[slice(*lower)]
        level = max((self.login(*v) for v in self.visitors_in(*higher)), default=Pass.ANYONE)
        if level < Pass.ACCOUNT or not _ROLE.search(self._spelled(text)) or self._claimed(text):
            return Pass.ANYONE
        roles = _LITERAL.findall(needed) or [
            self.texts[n[0]] for n in _NAME.finditer(needed) if n[0] in self.texts
        ]
        if not roles:
            return because(Pass.UNKNOWN, self.why(Reason.PERMISSION, left[0]))
        order = self._root(needed)
        lowest = re.search(rf"[\[{{]\s*[\"'`]?{re.escape(roles[0].strip(_QUOTES))}\b", order)
        everyone = lowest or _EVERYONES_ROLE.fullmatch(roles[0])
        return Pass.ACCOUNT if everyone or roles[0] == "0" else Pass.CERTAIN

    def _spelled(self, text: str) -> str:
        """The text, with the value of each short name: `role` is `user.role`"""
        names = [n[0] for n in islice(_NAME.finditer(text), 5) if n[0] in self.values]
        return " ".join([text, *(self.origin(n) for n in names)])

    def _compared(self, left: Span, right: Span, equal: bool) -> Proof:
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
        b = self.fixed(b) or b
        value = self.fixed(a)
        if value is not None and _LITERAL.fullmatch(b):  # minimum === "viewer", called with "lead"
            same = value.strip(_QUOTES) == b.strip(_QUOTES)
            return Pass.ANYONE if same is equal else Pass.NOBODY
        if not equal or _DEVELOPMENT.search(f"{a} {b}"):
            return Pass.ANYONE
        knows, sources = [self.login(*left), self.login(*right)], [self.origin(a), self.origin(b)]
        level = max(knows)
        if any(map(_ENV.search, sources)):  # compared with a secret that only the server knows
            sent, ours = (a, b) if _ENV.search(sources[1]) else (b, a)
            if level >= Pass.ACCOUNT and not claimed:
                return Pass.CERTAIN  # user.email === process.env.OWNER_EMAIL
            asks = claimed or _FROM_CALLER.search(self.origin(sent))
            return self._secret(sent, ours, left[0]) if asks else Pass.ANYONE
        if re.search(rf"(?:\|\||\?\?)\s*{re.escape(b)}", sources[0]):  # user.role ?? "captain"
            return because(Pass.UNKNOWN, self.why(Reason.PERMISSION, left[0]))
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

    def _secret(self, sent: str, ours: str, at: int, is_list: bool = False) -> Proof:
        """The caller sent the same text as in our settings. Is that a secret, or something that
        everybody knows, such as the address of the website?"""
        sent, made = f"{sent} {self.origin(sent)}", f"{ours} {self.origin(ours)}"
        if ours in self.values and self.values[ours][1][0] == "{":  # { KEY = "dev" } = process.env
            spare = re.search(rf"\b{re.escape(ours)}\s*=\s*[\"'`][^\"'`]", self.values[ours][1])
            made += " env.KEY || 'x'" if spare else ""
        if _NO_SECRET.search(sent) or not _IS_SECRET.search(f"{sent} {made}"):
            return because(Pass.WEAK, self.why(Reason.UNCHECKED, at))
        if _PUBLIC_KEY.search(made):
            return because(Pass.WEAK, self.why(Reason.UNCHECKED, at))
        if _SPARE_KEY.search(made) or is_list and _SPARE_TEXT.search(_SPLITS.sub("", made)):
            return way_in(Pass.CERTAIN, self.why(Reason.WAY_IN, at))
        return Pass.CERTAIN

    def login(self, start: int, end: int) -> Proof:
        """Like who(), but a second way into the login is only noted: see _with_ways()."""
        found = self.who(start, end)
        self._open += [way for way in reasons(found) if others(found)]
        return others(found) or found

    def _with_ways(self, work: Callable[..., Proof], *about: object) -> Proof:
        """If the login has a way in for guests, a guest may also have the role that we ask for."""
        before, self._open = self._open, []
        found = work(*about)
        ways, self._open = self._open, before
        ways = [way for way in ways if way.reason is Reason.WAY_IN]
        return way_in(found, *ways) if ways and found >= Pass.ACCOUNT else found

    def _role(self, level: Pass, holder: str, roles: list[str]) -> Proof:
        """Somebody has one of these roles. Is it the visitor, and is it a special role?"""
        if self._claimed(holder):
            return min(level, Pass.WEAK)
        if any(map(_EVERYONES_ROLE.fullmatch, roles)):
            return max(level, Pass.WEAK)
        # row.role, where row says who is in which team: a role there says nothing about other teams
        root = re.match(r"\W*(\w+)", holder)
        row = self.value(root[1]) if root else None
        if row and (in_team := self._membership(*row)):
            return in_team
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
        if value and any(
            not self._sent(*who) and self._is_checked(*who) for who in self.visitors_in(*value)
        ):
            return True
        for found in islice(_NAME.finditer(text), 40):  # [user.id]: where does `user` come from?
            if _FROM_REQUEST.search(self.origin(found[0].partition(".")[0])):
                return True
        if SESSION_KEY.search(text) or LOGS_IN.search(self.code, self.start, self.end):
            return True
        return ".from(" in text and not _PICKS_ROW.search(text)

    def _membership(self, start: int, end: int, counted: bool = False) -> Proof | None:
        """Is this one row that says that the visitor belongs to one team, board or project?

        db.membership.findFirst({ where: { teamId, userId: user.id } }). Somebody made this row for
        this person and this team, so it is more than a login. If all of it comes from the visitor
        (`teamId: user.teamId`), everybody has such a row. An empty list is "true" too, so for a
        list somebody has to look at what is in it (`counted`). The answer remembers which team.
        """
        text = self.code[start:end]
        if not counted and _MANY.search(text) and not _ONE.search(text):
            return None
        if not _QUERY.search(text) or not _MEMBERS.search(text) or _WRITES.search(text):
            return None
        if teams.is_no_member(text):
            return None
        mine = [
            (a, b) for a, b in self.visitors_in(start, end)
            if self.is_id(a, b) and self._is_checked(a, b)
            and not _INVITED_BY.search(self.code[max(a - 60, start) : a])
        ]  # fmt: skip
        if not mine or any(self._sent(*me) for me in mine):
            return None
        named: list[str] = []  # how the query names the team
        for key in islice(_KEY_VALUE.finditer(self.code, start, end), 40):
            name = next(filter(None, key.groups()))
            if _PERSON_KEY.search(name):
                continue
            short = key[1] and key[0][-1] in ",}"  # { teamId, ... }
            at = key.start(1) if short else key.end()
            stop = expression_end(self.source, at, end)
            value = self.code[at:stop].strip()
            if value and not _LITERAL.fullmatch(value) and not _EMPTY.fullmatch(value):
                if not any(a < stop and at < b for a, b in mine):
                    named.append(value)
        named = named or self._in_sql(start, end, mine)
        return member(teams.team_of(self, named, start)) if named else None

    def _in_sql(self, start: int, end: int, mine: list[Span]) -> list[str]:
        """teamId, in `... where team_id = $1 and user_id = $2`, [teamId, user.id]"""
        keys = [k for k in _SQL_KEY.findall(self.code[start:end]) if not _PERSON_KEY.search(k)]
        opener = self.bare.find("[", start, end)
        if not keys or opener < 0:
            return []
        return [
            self.code[at:stop]
            for at, stop in split(self.source, opener)
            if not any(a < stop and at < b for a, b in mine)
            and not _LITERAL.fullmatch(self.code[at:stop].strip())
        ]

    def _in_list(self, listed: str) -> Proof:
        """team.members.some(...), memberIds.includes(user.id), team.roles[user.id]"""
        if self._from_caller(listed):
            return Pass.WEAK
        holder = re.match(r"\W*([\w$]+(?:\??\.[\w$]+)*)", listed)
        name = holder[1] if holder else ""
        return member(teams.team_of(self, [name.rpartition(".")[0].rstrip("?") or name]))

    def _claimed(self, text: str) -> bool:
        texts = text, self._root(text)
        return any(_CLAIMED.search(t) or _FROM_FORM.match(t) or self._decodes(t) for t in texts)

    def _decodes(self, text: str) -> bool:
        """Does this text call something that reads a token without a check?"""
        calls = {m[1] for m in islice(_CALL.finditer(text[:500]), 8) if m[1]}
        return any(self.checks.only_decodes(self.path, name) for name in calls)

    def _term(self, start: int, end: int, want: bool) -> Proof:
        """A term without a comparison: `user`, `me.isVet`, `isAdmin(user)`, `list.includes(x)`."""
        if cast := _CAST.search(self.bare, start, end):  # getUser() as Member
            return self.prove(start, cast.start(), want)
        if want and (guest := self._instead(start, end)):
            level = self.prove(start, guest[0], want)
            return way_in(level, guest[1]) if level >= Pass.ACCOUNT else level
        if start not in self._waited and self.is_promise(start, end):
            return Pass.ANYONE if want else Pass.NOBODY
        text, opener = self.code[start:end], self.bare.find("(", start, end)
        keyed = _BY_KEY.fullmatch(text)  # board.roles[user.id]
        if want and keyed and self.is_who(start + keyed.start(2), start + keyed.end(2)):
            return self._in_list(keyed[1].rstrip("?!."))
        if want and (found := self._membership(start, end)) is not None:
            return found
        if opener > 0 and re.search(r"\.(?:includes|has|some|find)\s?$", self.bare[start:opener]):
            return self._with_ways(self._listed, start, opener) if want else Pass.ANYONE
        call = _CALL.match(self.bare, start, end)
        if call and call[1]:
            return self._called(call[1], start, end, want)
        root = re.match(r"([A-Za-z_$][\w$]*)([\w$.?!\[\]\"']*)", text)
        if not root:  # { user, role }
            named = list(self.visitors_in(start, end)) if want and text[:1] == "{" else []
            if any(self._is_checked(*who) for who in named):
                return Pass.ACCOUNT
            return because(Pass.WEAK, self.why(Reason.UNCHECKED, start)) if named else Pass.ANYONE
        rest, value, level = re.sub(r"[?!]|\[0\]", "", root[2]), self.value(root[1]), Pass.ANYONE
        fields = value and (rest or self.values[root[1]][1][0] in "{[")
        if fields and self.is_promise(*value):  # a promise has no .user
            return because(Pass.WEAK, self.why(Reason.CHECK, value[0])) if want else Pass.ANYONE
        if not value and not rest and self._from_verify(root[1], start, want):
            return Pass.ACCOUNT
        if value:
            if want and rest in ("", ".length", ".data", ".rows", ".rowCount", ".rows.length"):
                if _ROLE_FILTER.search(self.code, *value) and self._names_visitor(*value):
                    return Pass.CERTAIN  # the row that says that this visitor is an admin
                counted = "[0]" in root[2] or "ength" in rest or "Count" in rest
                counted = counted or self.values[root[1]][1][0] == "["  # const [row] = ...
                if (found := self._membership(*value, counted)) is not None:
                    return found
            names = self.values[root[1]][1]
            if not rest and names[0] not in "{[":
                found = self.prove(*value, want)
                if want and found >= Pass.ACCOUNT and (made := self._made_up_later(root[1])):
                    return way_in(found, made)
                return found
            if not rest:  # const { user: me, error } = await requireUser()
                renamed = re.search(rf"(\w+)\s?:\s?(?:\{{[^{{}}]*)?\b{re.escape(root[1])}\b", names)
                rest = f".{renamed[1] if renamed else root[1]}"
            field = re.match(r"\W*(\w*)", rest)[1]
            level = self._field(value, field, want)
            if _IS_ERROR.fullmatch(field):
                return level if want else both(level, self.who(*value))
        if not want:
            return max(level, Pass.ACCOUNT) if re.search(r"(?i)anonymous$|guest$", rest) else level
        level = both(level, self.who(start, end))
        special = _ROLE.search(rest) or _SPECIAL.search(rest) and not _NOT_SPECIAL.search(text)
        if special and not _NOT_SPECIAL.search(rest):
            if level == Pass.ACCOUNT:
                return Pass.WEAK if self._claimed(text) else Pass.CERTAIN
            if others(level) == Pass.ACCOUNT:  # a guest may have this role too
                return way_in(Pass.CERTAIN, *level.why)
        return level

    def _from_caller(self, holder: str) -> bool:
        """Is this list from the body of the request? Then the visitor chose what is in it."""
        root = self._root(holder)
        if _QUERY.search(root) and not _SENT_BY_CALLER.search(holder):
            return False  # it comes from the database
        return self._claimed(holder) or any(map(_SENT_BY_CALLER.search, (holder, root)))

    def _made_up_later(self, name: str) -> Why | None:
        """let user = await getUser(); if (DEMO) user = DEMO_USER;"""
        for at in self.later.get(name, [])[:20]:
            if self.is_made_up(at, expression_end(self.source, at, self.end)):
                return self.why(Reason.WAY_IN, at)
        return None

    def is_made_up(self, start: int, end: int) -> bool:
        """Is this a visitor who never logged in: DEMO_USER, or { id: "guest", role: "admin" }?"""
        text = self.code[start:end].strip(" ()\n;")
        if not text or _EMPTY.fullmatch(text) or _LITERAL.fullmatch(text):
            return False
        called = _CALL.match(self.bare, _AWAIT.match(self.bare, start).end(), end)
        if called:
            return bool(_GUEST.search(called[1] or ""))
        name = re.fullmatch(r"[A-Za-z_$][\w$.]*", text)
        if name and _GUEST.search(text):
            return True
        made = self.origin(text) if name else text
        if name and made == text or next(self.visitors_in(start, end), None):
            return False
        plain = re.search(r"=\s*(\{[^{}]*\})", made) if name and "=" in made else None
        made = plain[1] if plain else made
        return bool(_FIXED_PERSON.match(made)) and not re.search(r"\(|\bawait\b", made)

    def _field(self, value: Span, field: str, want: bool) -> Proof:
        """What does `result.ok` prove, where result = await checkAdmin()?"""
        call = _CALL.match(self.bare, _AWAIT.match(self.bare, value[0]).end(), value[1])
        return self._proves(call[1], *value, want, field) if call and call[1] else Pass.ANYONE

    def _proves(self, name: str, start: int, end: int, want: bool, field: str = "") -> Proof:
        """What we know if the answer of this helper (or a field of it) is truthy or falsy."""
        level, at = Pass.ANYONE, _AWAIT.match(self.bare, start).end()
        for place in self.checks.declared(self.path, name):
            other = self.checks.scope(place, self.given_to(start, end, place))
            key = "answer", want, field
            found = other.once(key, lambda other=other: other.answer(want, field))
            level = both(level, self._from_helper(found, at, end, place))
            if level and self._never_awaited(place, at):  # a promise is always "true"
                return at_most_weak(level, self.why(Reason.CHECK, at, name))
        return level

    def _from_helper(self, found: Proof, at: int, end: int, place: Place) -> Proof:
        """needMember(teamId, user): the team has another name here than in the helper"""
        return for_team(found, lambda team: teams.seen_by_caller(self, at, end, place, team))

    def _never_awaited(self, helper: Place, at: int) -> bool:
        """if (!isAdmin(user)) ..., where isAdmin is async"""
        if not not_awaited(parse(self.checks.repo.files[helper[0]]), helper[1], self.source, at):
            return False
        if re.search(r"\bawait\s[\s(]*\Z", self.bare[max(at - 100, self.start) : at]):
            return False  # await getUser().catch(() => null): `null` is an answer too
        kept = _KEPT.search(self.bare, max(at - 100, self.start), at)  # const me = getUser();
        return not kept or not re.search(rf"\bawait\s+\(?{kept[1]}\b", self.bare[at : self.end])

    def _listed(self, start: int, opener: int) -> Proof:
        """["admin", "vet"].includes(user.role), ADMINS.includes(user.email), ids.includes(me.id)"""
        inside = opener + 1, self.source.pairs.get(opener, opener)
        value, listed, level = (
            self.code[slice(*inside)].strip(),
            self.code[start:opener],
            self.login(*inside),
        )
        fixed = value if _LITERAL.fullmatch(value) else self.origin(value).strip()
        if _ROLE.search(value) and not _LITERAL.fullmatch(fixed):
            source = listed if "[" in listed else self._root(listed)
            return self._role(level, value, re.findall(r"[\"'`]\w+[\"'`]", source))
        if _ROLE.search(listed) and self.login(start, opener) >= Pass.ACCOUNT:
            if _LITERAL.fullmatch(fixed):  # user.roles.includes("admin")
                return self._role(self.login(start, opener), listed, [fixed])
            if level < Pass.ACCOUNT and not self._sent(*inside):
                return because(Pass.UNKNOWN, self.why(Reason.PERMISSION, start))
        elif _ROLE.search(listed) and _LITERAL.fullmatch(value):
            return self._role(self.login(start, opener), listed, [value])
        if (rights := self._rights(start, opener, fixed)) is not None:
            return rights
        if _ENV.search(self._list_in(listed)) and self._comes_with_request(value):
            # KEYS.includes(req.get("x-api-key")): is it a list of secrets?
            return self._secret(value, self._list_in(listed, words=True), start, is_list=True)
        if _MEMBER_LIST.search(self._list_in(listed, words=True)) and self.is_who(*inside):
            return self._in_list(self._list_in(listed, words=True))
        if self._claimed(value) or level < Pass.ACCOUNT:
            return min(level, Pass.WEAK)
        if re.search(r"(?i)email$", value) and re.search(r"(?i)admin|staff|allow", listed):
            return Pass.CERTAIN
        return Pass.OWNER if _ID.search(value) else Pass.ACCOUNT

    def _rights(self, start: int, opener: int, wanted: str) -> Proof | None:
        """RIGHTS[user.role].includes("sink"): does every role have this right?"""
        table = _TABLE.match(self.code, start, opener)
        if not table or not _LITERAL.fullmatch(wanted):
            return None
        level = max((self.login(*v) for v in self.visitors_in(*table.span(2))), default=Pass.ANYONE)
        for file, a, b in self.checks.declared(self.path, table[1])[:1] if level else ():
            source = parse(self.checks.repo.files[file])
            made = _OBJECT.match(source.bare, a, b)
            roles = values_in(source, made.end() - 1).values() if made else ()
            lists = [source.code[slice(*role)] for role in roles]
            if (
                level >= Pass.ACCOUNT
                and lists
                and all(re.match(r"\[[^\[\].]*\]", x) for x in lists)
            ):
                everyone = all(wanted.strip(_QUOTES) in re.findall(r"[\w:.-]+", x) for x in lists)
                return Pass.ACCOUNT if everyone else Pass.CERTAIN
        return None

    def _list_in(self, listed: str, words: bool = False) -> str:
        """The list in `KEYS.includes(`: how it is written (`words`), or what its value is"""
        name = listed.strip("!( \n").rpartition(".")[0].rstrip("?! ")
        return name if words else f"{name} {self.origin(name)}"

    def _comes_with_request(self, value: str) -> bool:
        return bool(_KEY_SENT.search(f"{value} {self.origin(value)}"))

    def _called(self, name: str, start: int, end: int, want: bool) -> Proof:
        text, last = self.code[start:end], name.rpartition(".")[2]
        looks_like_check = _ROLE_GUARD.search(last) or _OWNER_GUARD.match(last)
        if self.checks.declared(self.path, name):
            level = self._proves(name, start, end, want)
            if level == Pass.CERTAIN and self._claimed(text):
                return Pass.WEAK
            if level or not want:
                return level
            if looks_like_check:
                return because(Pass.UNKNOWN, self.why(Reason.CHECK, start, name))
            return self.who(start, end)
        if not want:
            return Pass.ANYONE
        if _SIGNED.search(text):
            whole = self.code[self.start : self.end]  # which secret is it compared with?
            ours = "timingSafeEqual" not in text or re.search(r"createHmac|\benv\b|SECRET", whole)
            if ours and _SIGNED_LOGIN.search(whole) and not _SIGNED_MESSAGE.search(whole):
                return Pass.ACCOUNT  # the app signs the cookie of each visitor itself
            return Pass.CERTAIN if ours else Pass.WEAK
        if own_code(self.checks.repo, self.path, name):  # ours, but its code can't be found
            named = looks_like_check or self.checks.by_name(name, text)
            missing = because(Pass.WEAK, self.why(Reason.MISSING, start, name))
            return both(self.who(start, end), missing if named else Pass.ANYONE)
        opener = self.bare.find("(", start, end)
        if last == "equals":  # order.owner.equals(req.user._id)
            level = max(self.who(start, opener), self.who(opener + 1, end - 1))
            return Pass.OWNER if level >= Pass.ACCOUNT else Pass.ANYONE
        if looks_like_check and self.is_who(opener, end):
            return Pass.CERTAIN if _ROLE_GUARD.search(last) else Pass.OWNER
        return max(self.who(start, end), min(self.checks.by_name(name, text), Pass.ACCOUNT))

    # --- Is this value the visitor? ---

    def who(self, start: int, end: int) -> Proof:
        """ACCOUNT if this value is the signed-in visitor (or something of them), WEAK if it is
        only what a cookie or header says."""
        return self.once((start, end), lambda: self._found_out(start, min(end, start + 1500)))

    def _found_out(self, start: int, end: int) -> Proof:
        why = self.why(Reason.UNCHECKED, start)
        for operator in ("??", "||"):  # (await getUser()) ?? DEMO_USER
            parts = split_on(self.source, start, end, operator)
            if len(parts) > 1:
                return because(self._someone(parts), why)
        if guest := self._instead(start, end):
            level = self.who(start, guest[0])
            return way_in(level, guest[1]) if level >= Pass.ACCOUNT else level
        halves = self._halves(start, end)
        if any(self.is_made_up(*half) for half in halves):  # DEMO ? DEMO_USER : await getUser()
            return because(self._someone(halves), why)
        return because(self._who(start, end), why)

    def _instead(self, start: int, end: int) -> tuple[int, Why] | None:
        """Where `.catch(() => GUEST)` starts: if the login fails, somebody made up comes in"""
        caught = _INSTEAD.search(self.bare, start, end)
        if caught and self.is_made_up(caught.end(), expression_end(self.source, caught.end(), end)):
            return caught.start(), self.why(Reason.WAY_IN, caught.start())
        return None

    def _someone(self, parts: list[Span]) -> Proof:
        """One of these values is the visitor. Is one of them made up?"""
        made_up = [part for part in parts if self.is_made_up(*part)]
        level = max((self.who(*part) for part in parts if part not in made_up), default=Pass.ANYONE)
        if made_up and level >= Pass.ACCOUNT:
            return way_in(level, *(self.why(Reason.WAY_IN, at) for at, _ in made_up))
        return level

    def _who(self, start: int, end: int) -> Proof:
        text, first = self.code[start:end], _AWAIT.match(self.bare, start).end()
        verified = _VERIFIES.search(text)
        if not verified and (_CLAIMED.search(text) or self._decodes(text)):
            return Pass.WEAK
        self._waits_for(start, end)
        if start not in self._waited and self.is_promise(start, end):
            return because(Pass.WEAK, self.why(Reason.CHECK, start))
        if verified or _LOOKS_UP.search(text) or self.checks.visitor.match(self.code, first):
            own = _CALL.match(self.bare, first, end)  # our own getUser() may read a plain cookie
            if not verified and own and own[1] and self.checks.declared(self.path, own[1]):
                level = self._proves(own[1], start, end, True)
                if others(level):
                    return level
                stop = self.source.pairs.get(own.end(), own.end())
                named = _LOOKS_UP.search(f"{own[1]}()")
                if not named or _LOOKS_UP.search(self.code, stop, end):
                    return Pass.ACCOUNT  # client().auth.getUser(token)
                return min(level or Pass.WEAK, Pass.ACCOUNT)
            return Pass.ACCOUNT
        root, call = _NAME.match(self.bare, first, end), _CALL.match(self.bare, first, end)
        if root and self._is_given(root[0], start):
            return Pass.ACCOUNT
        if root and (value := self.value(root[0])):
            level = Pass.ANYONE if value[0] <= start < value[1] else self.who(*value)
            if level >= Pass.ACCOUNT and (made := self._made_up_later(root[0])):
                return way_in(level, made)
            return level
        if call and call[1] and (level := self._proves(call[1], start, end, True)):
            return min(level, Pass.ACCOUNT)
        if self._asks_database(
            start, end
        ):  # `select ... where token = ...`: the database knows whose it is
            keyed = (
                SESSION_KEY.search(text) or _STORED_SESSION.search(text) or _KEY_TABLE.search(text)
            )
            for at, stop in self.visitors_in(start, end, cookies=True):
                if not keyed and self._sent(at, stop):
                    continue  # an id from a cookie or header: the caller picks the row
                if not keyed and not self._is_checked(at, stop):
                    return Pass.WEAK  # an id from a token that nobody checked
                stored = _KEY_TABLE.search(text) or _STORED_SESSION.search(text)
                if keyed and stored or _OWN_ID.search(self.code[max(at - 60, start) : at]):
                    return Pass.ACCOUNT
                if _PEOPLE.search(text):
                    return Pass.ACCOUNT
        cookie = _COOKIE.search(text) or "searchParams" not in text and self._reads_cookie(text)
        is_login = cookie and _LOGIN_WORD.search(text)
        return Pass.WEAK if is_login else Pass.ANYONE

    def _asks_database(self, start: int, end: int) -> bool:
        """jar.get("session") reads a cookie, and doc(id).get() a database."""
        text = self.code[start:end]
        found = [m for m in islice(_QUERY.finditer(text), 20)]
        return any(m[0] != ".get(" or not self._reads_cookie(text) for m in found)

    def _reads_cookie(self, text: str) -> bool:
        """request.cookies.get("x"), or jar.get("x") with const jar = await cookies()"""
        read = _GETS.search(text)
        if not read:
            return False
        holder = read[1]
        root = holder.partition(".")[0].partition("(")[0]
        return bool(_COOKIE_JAR.search(holder) or _COOKIE_JAR.search(self.origin(root)[:100]))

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
            read = cookies and value and self._reads_cookie(self.code[slice(*value)])
            if read or self._is_given(match[0], match.start()):
                yield match.span()
            elif value and self._from_visitor(*value):
                yield match.span()

    def _from_visitor(self, start: int, end: int) -> bool:
        """const me = await db.user.findUnique({ where: { id: session.user.id } })"""
        inside = lambda: Pass(bool(next(self.visitors_in(start, end), None)))  # noqa: E731
        return bool(self.who(start, end) or self.once(("inside", start, end), inside))

    def is_who(self, start: int, end: int) -> bool:
        """Is this value the visitor or their id, and not just their name or picture?"""
        found = self.visitors_in(start, end)
        return any(self.is_id(*who) and self._is_checked(*who) for who in found)

    def _is_checked(self, start: int, end: int) -> bool:
        """Did somebody check who this visitor is? The fields of a decoded token prove nothing."""
        return bool(self.once(("checked", start, end), lambda: self._checked(start, end)))

    def _checked(self, start: int, end: int) -> Pass:
        value = self.value(self.code[start:end])  # self.bare is empty inside `...${user.id}`
        level = max(self.who(start, end), self.who(*value) if value else Pass.ANYONE)
        if level >= Pass.ACCOUNT or others(level):
            return Pass.ACCOUNT
        # Or is it a row that was found with the visitor's id?
        inside = self.visitors_in(*value) if value else ()
        return Pass.ACCOUNT if any(self._is_checked(*who) for who in inside) else Pass.ANYONE

    def _names_visitor(self, start: int, end: int) -> bool:
        return any(self._is_checked(*who) for who in self.visitors_in(start, end))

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
        values, parameters = split(self.source, opener), split(other, first)
        spread = any(self.bare.startswith("...", a) for a, _ in values)
        for value, parameter in zip(values, parameters, strict=False):
            text = other.code[slice(*parameter)].partition("}")[0]
            if text.startswith("{") and self.bare[value[0]] == "{":  # f({ id, userId: user.id })
                inside = [v for v in split(self.source, value[0]) if self.is_who(*v)]
                names.update(re.match(r"\W*(\w*)", self.code[a:b])[1] for a, b in inside)
                rest = [v for v in split(self.source, value[0]) if v not in inside]
                doubt = [v for v in rest if next(self.visitors_in(*v), None)]
                names.update("!" + re.match(r"\W*(\w*)", self.code[a:b])[1] for a, b in doubt)
                given = self._fixed_fields(value[0], "")
                missing = "*=" in given
                names |= given - {"*="}
                known = {name.partition("=")[0] for name in names}
                names |= _defaults(text, known) if missing else set()
            elif self.is_who(*value):  # a parameter `user`, or `{ user, id }: Auth`
                names.update(re.findall(r"\w+" if text[:1] == "{" else r"^\w+", text))
            elif self._sent(*value) or next(self.visitors_in(*value), None):
                names.update(f"!{word}" for word in re.findall(r"^\w+", text))
            elif name := re.match(r"\w+", text):
                if fixed := self._fixed_value(*value):
                    names.add(f"{name[0]}={fixed}")
                elif self.bare[value[0]] == "{":  # guarded({ role: "captain" }, ...)
                    names |= self._fixed_fields(value[0], f"{name[0]}.")
        last = other.code[slice(*parameters[-1])] if parameters and not spread else ""
        if rest := re.match(r"\.\.\.(\w+)", last):  # needs(...roles)
            texts = [self._fixed_value(*value) for value in values[len(parameters) - 1 :]]
            names |= {f"{rest[1]}=[{', '.join(texts)}]"} if all(texts) else set()
        for parameter in parameters[len(values) :] if not spread else ():
            text = other.code[slice(*parameter)]
            if not text.startswith("..."):
                names |= _defaults(text, set())
        return frozenset(names)

    def _fixed_value(self, start: int, end: int) -> str:
        """A text, number, true, false or a list of texts. "" if it is something else."""
        text = self.code[start:end].strip()
        text = text if _FIXED.fullmatch(text) else self.origin(text).strip()
        return text if _FIXED.fullmatch(text) else ""

    def _fixed_fields(self, opener: int, prefix: str) -> set[str]:
        found = set()
        for name, (start, end) in values_in(self.source, opener).items():
            value = self._fixed_value(start, end)
            # A field that we can't read must not look as if it were missing.
            found.add(f"{prefix}{name}={value or _UNREAD}")
        if "..." not in self.bare[opener : self.source.pairs.get(opener, opener)]:
            found.add(f"{prefix}*=")
        return found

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
            if kind == "if" and not self._about_method(condition):
                if self.prove(*condition, True) is Pass.NOBODY:
                    return None
                always &= self.prove(*condition, False) is Pass.NOBODY
            always &= kind != "branch"
        for condition, want in _depends(self.source, self.start, self.end, at):
            if self._about_method(condition):
                continue
            if self.prove(*condition, want) is Pass.NOBODY:
                return None
            always &= self.prove(*condition, not want) is Pass.NOBODY
        return always

    def _about_method(self, condition: Span) -> bool:
        """if (req.method === "POST"), and we don't know with which method the door is opened"""
        about = _METHOD.fullmatch(self.code[slice(*condition)])
        if about:
            self.checks.asked_address = True
        return bool(about) and not self.visit.method

    def _sometimes(self, found: Proof, at: int, mode: str = "") -> Proof:
        """A check that only runs under some condition. Is that a setting, or the address?"""
        blocks = around(self.source, at, self.start)
        conditions = [c for kind, c, _ in blocks if kind == "if"]
        conditions += [c for c, _ in _depends(self.source, self.start, self.end, at)]
        for _, body, other in self.elses:  # } else { requireLogin() }
            if other[0] <= at < other[1]:
                conditions += [c for c, inner, _ in self.elses if inner == body]
        for condition in conditions:
            # `if (SECRET && signature)` is no setting: who sends no signature isn't checked
            if all(self.is_setting(*part) for part in self.parts(condition)):
                return way_in(found, self.why(Reason.WAY_IN, condition[0]))
        for condition in conditions:
            if any(self._address(*part)[0] for part in self.parts(condition)):
                return at_most_weak(found, self.why(Reason.ADDRESS, condition[0]))
        return at_most_weak(found, self.why(Reason.CHECK, conditions[0][0] if conditions else at))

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

    def wall(self, mode: str, skip: tuple[Span, ...]) -> Proof:
        actions = INLINE_ACTION.finditer(self.code, self.start + 1, self.end)  # doors of their own
        skip += tuple((m.start(), self.source.pairs.get(m.start(2), m.end())) for m in actions)
        level, ways = Pass.ANYONE, []
        if len(self.ifs) == MAX_IFS:  # BREAK didn't read all of it
            level = because(Pass.WEAK, self.why(Reason.TOO_MUCH, self.start))
        sometimes: list[Proof] = []  # what checks prove that don't always run
        early: list[tuple[list, str, Span]] = []  # if (...) return Response.json(await ...)
        checked: list[int] = []  # where somebody without a login is stopped
        changes = _first_change(self.source, self.start, self.end)

        def in_time(found: Proof, at: int, throws: bool = True) -> Proof:
            """A check after the first change of data, or one whose error is caught, is weak."""
            if not found:
                return found
            caught = throws and swallowed(self.source, at, self.start, self.end)
            if at > changes or caught:
                return at_most_weak(found, self.why(Reason.CHECK, at))
            return found

        for condition, body, at in self.ifs:
            runs, after = self.runs(at, skip), self._without_dead_half(body)
            if runs is None or self.prove(*condition, True) is Pass.NOBODY:
                continue
            found = self._refusal(condition, body, after, mode)
            found = in_time(found, at, not re.search(r"\breturn\b", after))
            if found >= Pass.ACCOUNT or others(found):
                checked.append(at)
            elif mode == "handler" and "return" in after and _ASKS_DATA.search(after):
                early.append(([(condition, True), *self._reached_by(at)], after, body))
            goes_on = self._goes_on(after, mode)
            if goes_on and (mode == "guard" or runs and found == Pass.ANYONE):
                ways.append(([(condition, True), *self._reached_by(at)], after, at))
            elif runs:
                level = both(level, found)
            elif found:
                sometimes.append(self._sometimes(found, at))
        for match in _CHOICE.finditer(self.code, self.start, self.end) if mode != "helper" else ():
            if self.runs(match.start(1), skip):
                a, b = match.span(1)
                a += self.bare[a] == "(" and self.source.pairs.get(a, a) >= b  # (ok ? x : y)
                level = both(level, self.prove(a, b, True))
        for name, start, end in self.calls():
            if _in_condition(self.source, self.start, self.end, start):
                continue
            found = in_time(self._stops(name, start, end, mode), start)
            if found >= Pass.ACCOUNT or others(found):
                checked.append(start)
            if found and (runs := self.runs(start, skip)) is not None:
                if runs:
                    level = both(level, found)
                else:
                    doubt = self._sometimes(found, start)
                    by_address = reasons(doubt)[:1] and reasons(doubt)[0].reason is Reason.ADDRESS
                    if self.checks.by_name(name, "") or others(doubt) or by_address:
                        sometimes.append(doubt)
        for used in _MIDDLEWARE.finditer(self.bare, self.start, self.end):  # TanStack Start
            for start, end in split(self.source, used.end()):
                level = both(level, self.checks.guard(self.path, start, end, self.visit))
        if level < Pass.ACCOUNT and not others(level):
            level = both(level, *sometimes)
        if mode == "guard":
            ways += self._loose_ways()
        for conditions, after, (a, b) in early if level >= Pass.ACCOUNT else ():
            if a < min(checked, default=0) and not any(a <= at < b for at in checked):
                if self._through(conditions, after, a) in (None, Pass.ANYONE):
                    level = way_in(level, self.why(Reason.WAY_IN, conditions[0][0][0]))
        level = self._after_ways(level, ways, mode) if ways else min(level, Pass.CERTAIN)
        if mode != "handler" and (unchecked := self._unchecked_visitor()):
            return unchecked
        made_up = self._made_up_visitors() if level and mode != "handler" else []
        level = way_in(level, *made_up) if made_up else level
        if mode == "handler":
            return level
        return for_team(level, lambda team: teams.handed_on(self, team, mode == "guard"))

    def _without_dead_half(self, body: Span) -> str:
        """`return optional ? next() : refuse()`, where the caller said that nothing is optional"""
        text = own_text(self.source, body)
        chosen = _FIXED_CHOICE.search(self.bare, *body) if self.texts else None
        value = self.fixed(chosen[1]) if chosen else None
        if value is None:
            return text
        stop = expression_end(self.source, chosen.end(), body[1])
        halves = split_on(self.source, chosen.end(), stop, ":")
        a, b = halves[bool(not _EMPTY.fullmatch(value))] if len(halves) == 2 else (0, 0)
        return text[: max(a - body[0], 0)] + " " * (b - a) + text[max(b - body[0], 0) :]

    def _made_up_visitors(self) -> list[Why]:
        """if (DEMO) req.user = DEMO_USER: middleware that lets somebody in without a login"""
        found = []
        for match in islice(_SETS_VISITOR.finditer(self.code, self.start, self.end), 50):
            if self.runs(match.start()) is None:
                continue
            if self.is_made_up(match.end(), expression_end(self.source, match.end(), self.end)):
                found.append(self.why(Reason.WAY_IN, match.start()))
        return found

    def _unchecked_visitor(self) -> Proof | None:
        """req.user = jwt.decode(token): anybody can write such a token"""
        if _VERIFIES.search(self.code, self.start, self.end):
            return None
        for pattern in (_SETS_VISITOR, self.checks.remembers):
            for match in islice(pattern.finditer(self.code, self.start, self.end), 50):
                value = match.end(), expression_end(self.source, match.end(), self.end)
                text = self.code[slice(*value)]
                source = f"{text} {self._root(text)}"
                unread = _UNCHECKED.search(source) or self._decodes(source)
                unread = unread or pattern is _SETS_VISITOR and self._claimed(text)
                if unread and self.runs(match.start()):
                    return forged(self.why(Reason.UNCHECKED, match.start()))
        return None

    def _reached_by(self, at: int) -> list[tuple[Span, bool]]:
        """The conditions around a line: [(condition, the value it must have)]"""
        found = [(c, True) for kind, c, _ in around(self.source, at, self.start) if kind == "if"]
        for condition, _, (a, b) in self.elses:
            if a <= at < b and self.bare[a] == "{":
                found.append((condition, False))
        return found + _depends(self.source, self.start, self.end, at)

    def _loose_ways(self) -> list:
        """next() in an `else`, a `switch`, a loop or a `catch`: the lines after it never run"""
        found = []
        for match in islice(_LETS_IN.finditer(self.bare, self.start, self.end), 50):
            at = match.start()
            kinds = {kind for kind, _, _ in around(self.source, at, self.start)}
            in_if = any(a <= at < b for _, (a, b), _ in self.ifs)  # wall() saw this one
            if "branch" in kinds and not kinds & {"callback", "function"} and not in_if:
                found.append((self._reached_by(at), match[0], at))
        return found

    def _after_ways(self, level: Proof, ways: list, mode: str) -> Proof:
        """`if (...) return next()` lets some people in before the checks that follow."""
        last = _LAST_REFUSAL.search(self.code, max(self.end - 500, self.start), self.end)
        # All others are refused at the end
        closed = last and not any(a <= last.start() < b for _, (a, b), _ in self.ifs)
        if mode == "handler":
            lowest = min(self.prove(*conditions[0][0], True) for conditions, _, _ in ways)
            return max(level, min(lowest, Pass.CERTAIN)) if closed else min(level, Pass.CERTAIN)
        if not closed and level == Pass.ANYONE:
            return level
        passing, open_ways = [] if closed else [level], []
        for conditions, after, at in ways:
            found = self._through(conditions, after, at)
            if found is None:
                start = conditions[0][0][0] if conditions else at
                open_ways.append(self.why(Reason.WAY_IN, start))
            else:
                passing.append(found)
        found = min(either(*passing) if passing else Pass.CERTAIN, Pass.CERTAIN)
        return way_in(found, *open_ways) if open_ways and found else found

    def _through(self, conditions: list, after: str, at: int) -> Proof | None:
        """What is proven for those who get here? None: this is a second way in."""
        found = both(*(self.prove(*c, want) for c, want in conditions))
        if found >= Pass.ACCOUNT or others(found):
            return found
        if not conditions:
            return None
        # Who writes /LOGIN instead of /login has to log in, but the usual visitor doesn't
        usual = self.visit._replace(plain=bool(self.visit.url))
        usual = self.checks.scope((self.path, self.start, self.end), self.given, usual)
        if all(usual.prove(*c, not want) is Pass.NOBODY for c, want in conditions):
            return Pass.ANYONE  # a public address
        parts = [part for c, _ in conditions for part in self.parts(c)]
        if any(self._address(*part) == (True, None) for part in parts):
            return because(Pass.WEAK, self.why(Reason.ADDRESS, conditions[0][0][0]))
        if any(self.is_setting(*c) for c, _ in conditions):
            return None
        if re.search(r"\breturn\s+(?:null|undefined|false)\b", after):
            return Pass.ANYONE
        (condition, want), *_ = conditions
        others_have = self.prove(*condition, not want)
        if not others_have or _GUEST_FLAG.search(self.code[slice(*condition)]):
            return None
        if others_have == Pass.WEAK:
            return Pass.ANYONE  # `if (!token) return next()`: here a login is optional
        return because(Pass.WEAK, self.why(Reason.CHECK, condition[0]))

    def parts(self, condition: Span) -> list[Span]:
        """a, b and c in `a && b || c`"""
        parts = split_on(self.source, *condition, "||")
        return [inner for part in parts for inner in split_on(self.source, *part, "&&")]

    def _goes_on(self, after: str, mode: str) -> bool:
        if mode == "guard":
            silent = re.search(r"\breturn(?:\s+(?:null|undefined))?\s*(?:[;}]|\n|$)", after)
            return bool(_LETS_IN.search(after) or silent and not _KEEPS_OUT[mode].search(after))
        refuses = _THROWS.search(after) or _FORBIDDEN.search(after) or _NO_LOGIN.search(after)
        return "return" in after and not refuses

    def _refusal(self, condition: Span, body: Span, after: str, mode: str) -> Proof:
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
            return at_most_weak(level, self.why(Reason.CHECK, condition[0]))
        if level >= Pass.ACCOUNT or others(level):
            return level
        text = self.code[slice(*condition)]
        names = [n for n in re.findall(r"(?<![\w.])[a-z]\w*", text)[:5] if n in self.values]
        if _BAD_INPUT.search(after) or _PASSWORD.search(text + " ".join(map(self.origin, names))):
            return Pass.ANYONE
        if forbids:
            return because(both(Pass.UNKNOWN, level), self.why(Reason.PERMISSION, condition[0]))
        return because(Pass.WEAK if asks_login and not level else level,
                       self.why(Reason.LOGIN, condition[0]))  # fmt: skip

    def _calls_thrower(self, after: str) -> bool:
        """if (!user) stopHere(): does this helper always throw?"""
        call = re.match(r"[\s{]*(?:await\s+)?(\w+)\(", after)
        places = self.checks.declared(self.path, call[1])[:1] if call else []
        return any(_THROWS.search(own_text(parse(self.checks.repo.files[file]), (start, end)))
                   for file, start, end in places)  # fmt: skip

    def _stops(self, name: str, start: int, end: int, mode: str) -> Proof:
        """What a call proves, whatever the code does with the answer."""
        text, checks = self.code[start:end], self.checks
        signed = _SIGNED.search(f"{name}(")
        if signed or _VERIFIES.search(f"{name}(") or _VERIFIES.match(text):
            if "timingSafeEqual" in name or not self._catch_refuses(start, mode):
                return Pass.ANYONE
            if self.is_promise(start, end):  # jwtVerify(token, KEY); and nobody waits for it
                return because(Pass.WEAK, self.why(Reason.CHECK, start))
            if _NO_SIGNATURE.search(text):
                return because(Pass.WEAK, self.why(Reason.UNCHECKED, start))
            if not signed and self._callback(start, end):  # the callback has to look at the error
                return at_most_weak(Pass.ACCOUNT, self.why(Reason.UNCHECKED, start))
            return Pass.CERTAIN if signed else Pass.ACCOUNT
        head = self.bare[self.start : start]  # export const POST = withUser(async ...)
        leads = not re.search(r"[{;]|=>", re.sub(r"\{[^{}]*\}", "", head))
        if "." in name and leads and _WRAPPER.search(name.partition(".")[0]):
            name = name.partition(".")[0]  # authAction.schema(...).action(...)
        whole = leads or re.search(r"(?:\breturn|=>)\s+(?:await\s+)?$", head[-40:])
        # `return getUser()` in a helper: what getUser returns keeps nobody out
        inner = "handler" if leads else mode if whole else "helper"
        found = [
            self._from_helper(
                checks.wall(place, inner, self.visit, given=self.given_to(start, end, place)),
                start,
                end,
                place,
            )
            for place in checks.declared(self.path, name)
            if not (place[0] == self.path and place[1] <= self.start < place[2])
            and not parse(checks.repo.files[place[0]]).is_client
        ]
        if found and not self.bare[start] == "<" and self._not_awaited(name, start):
            return at_most_weak(max(found), self.why(Reason.CHECK, start, name))
        seen, why = max(found, default=None), self.why(Reason.CHECK, start, name)
        if seen is None:  # requireRole(claims, "lead"), and nobody checked these claims
            named = [self._is_checked(*who) for who in self.visitors_in(start, end)]
            if named and not any(named) and checks.by_name(name, text):
                return because(Pass.WEAK, self.why(Reason.UNCHECKED, start, name))
        unchecked = [w for w in reasons(seen or Pass.ANYONE) if w.reason is Reason.UNCHECKED]
        if leads and unchecked and not others(seen):  # it hands on a visitor that nobody checked
            return forged(unchecked[0])
        if seen is None and own_code(checks.repo, self.path, name):
            seen, why = Pass.ANYONE, self.why(Reason.MISSING, start, name)
        # `await isAdmin();` asks yes or no and throws the answer away. And deep inside other
        # helpers, a name such as verifySessionCookie says little.
        only_asks = re.search(r"(?:^|\.)(?:is|has|can|get)[A-Z_]\w*$", name)
        if only_asks or seen is Pass.ANYONE and checks.deep > 1:
            return seen or Pass.ANYONE
        return because(checks.by_name(name, text, seen), why)

    def _not_awaited(self, name: str, at: int) -> bool:
        """A check that nobody waits for, or whose refusal nobody hears."""
        for file, start, end in self.checks.declared(self.path, name)[:1]:
            other = parse(self.checks.repo.files[file])
            if answer_ignored((start, end), other, self.source, at, self.end):
                return True
            stop = self.source.pairs.get(self.bare.find("(", at), at) + 1
            return not_awaited(other, start, self.source, at) or self.is_promise(at, stop)
        return False

    def _callback(self, start: int, end: int) -> bool:
        """jwt.verify(token, KEY, (err, user) => ...)"""
        parts = split(self.source, self.bare.find("(", start, end))
        return bool(parts) and bool(re.search(r"=>|\bfunction\b", self.bare[slice(*parts[-1])]))

    def _from_verify(self, name: str, at: int, want: bool) -> bool:
        """In that callback: `if (err)` or `if (!user)`. Does this prove that the token is right?"""
        for _, _, opener in around(self.source, at, self.start):
            head = self.code[max(opener - 80, self.start) : opener + 1]
            if self.bare[opener] != "(" or not re.search(rf"(?:{_VERIFIES.pattern})\Z", head):
                continue
            given = _CALLBACK.search(self.bare, opener, at)
            names = re.findall(r"\w+", given[1]) if given else []
            if name in names[:2]:
                return want == (names.index(name) == 1)
        return False

    def _catch_refuses(self, at: int, mode: str) -> bool:
        """try { jwt.verify(token) } catch { return res.status(401) }: does it keep people out?"""
        for _, _, opener in around(self.source, at, self.start):
            if before(self.bare, opener).endswith("try"):
                caught = _CATCH.match(self.bare, self.source.pairs[opener] + 1)
                end = self.source.pairs.get(caught.end(), caught.end()) if caught else 0
                return not caught or bool(_KEEPS_OUT[mode].search(self.code, caught.end(), end))
        return True

    def answer(self, want: bool, field: str) -> Proof:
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
                found = self.prove(*condition, False)
                level = both(level, found) if found != Pass.NOBODY else level
        for name, start, end in self.calls():
            if self.runs(start):
                level = both(level, self._stops(name, start, end, "helper"))
        return both(level, self._returns()) if want else level

    def _returns(self) -> Proof:
        """The weakest of the things that this function can say yes with."""
        spans = [m.end() for m in islice(_RETURN.finditer(self.bare, self.start, self.end), 50)]
        arrow, found = _ARROW.match(self.bare, self.start, self.end), []
        guests: list[Why] = []  # if (DEMO) return DEMO_USER
        for start in spans + ([arrow.end()] if arrow else []):
            end = expression_end(self.source, start, self.end)
            text = self.code[start:end].strip(" ()\n")
            kinds = {block[0] for block in around(self.source, start, self.start)}
            if not text or _EMPTY.fullmatch(text) or kinds & {"callback", "function"}:
                continue
            refuses = _THROWS.search(text) or _NO_LOGIN.search(text) or _FORBIDDEN.search(text)
            names = re.findall(r"(?<![\w.])[a-z]\w*", text[:200])
            source = text + " ".join(self.origin(name) for name in names if name in self.values)
            if _ROLE_FILTER.search(source) and self._names_visitor(start, end):
                found.append(Pass.CERTAIN)
                continue
            level = both(self.prove(start, end, True), self.who(start, end))
            setting = False
            for condition, body, _ in self.ifs:  # if (user.isVet) return true
                if body[0] <= start <= body[1]:
                    level = both(level, self.prove(*condition, True))
                    setting = setting or self.is_setting(*condition)
            if level < Pass.ACCOUNT and (setting and not refuses or self.is_made_up(start, end)):
                guests.append(self.why(Reason.WAY_IN, start))
            else:
                found.append(level)
        level = either(*found)
        if guests:
            return way_in(level, *guests) if level >= Pass.ACCOUNT else Pass.ANYONE
        return level
