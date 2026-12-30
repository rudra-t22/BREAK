"""The words and signs that `_js_guards.py` looks for in JavaScript code."""

from __future__ import annotations

import re

# --- Where the code gets the visitor from ---
VISITOR = re.compile(
    r"\b(?:req(?:uest)?|ctx|context|c|event|locals)[?!]?\.(?:user|auth|account|jwt|token|decoded|uid)\w{0,20}"
    r"|\b(?:req(?:uest)?|ctx|context|event)[?!]?\.session[?!]?\.\w{1,30}"
    r"|\bres\.locals\.(?:user|me|account|member|session)\w{0,20}"
    r"|\b(?:c|ctx|context)\.(?:get\(\s?[\"'](?:user|session|auth|jwt|account|uid)|var\.\w)"
    r"|\bsession\.get\("
)
# A package looks up who it is: await auth(), supabase.auth.getUser()
LOOKS_UP = re.compile(
    r"\bauth\.getUser\s?\(|\bgetUser\(\s?\)|\bisAuthenticated\(\s?\)"
    r"|\b(?:getServerSession|getSession|currentUser|getCurrentUser|getToken|getClaims|getAuth"
    r"|unstable_getServerSession|getServerAuthSession|getIronSession|validateRequest"
    r"|validateSession|(?<!\.)auth)\s?(?:<\w{1,40}>)?\("
)
# These throw if the login token is wrong.
VERIFIES = re.compile(
    r"\b(?:jwtVerify|verifyIdToken|verifySessionCookie|verifyToken|unsealData|jwt\.verify"
    r"|jsonwebtoken\.verify|verifyJwt|verifyJWT)\s?\(|(?<![\w.])verify\(\s?\w*(?:[tT]oken|jwt)"
)
# Another company's server signs its messages, so only that server gets through.
SIGNED = re.compile(
    r"\bconstructEvent(?:Async)?\(|\b(?:wh|webhook|svix|webhooks)\w{0,20}\.verify\w{0,20}\("
    r"|\bverify(?:Webhook|Signature|QstashSignature)\w{0,20}\(|\btimingSafeEqual\("
)
COOKIE = re.compile(
    r"\bcookies?\b[^;\n]{0,60}(?:\.get\(|\.\w)|\bgetCookie\(|\bheaders?\b[^;\n]{0,40}"
    r"(?:\.get\(|\.\w|\[|\()|\bgetRequestHeader\(|\bcookieStore\b|\bBearer\b"
)
LOGIN_WORD = re.compile(r"(?i)session|token|auth|sid\b|jwt|login|bearer|[\"'](?:user|uid)")
CLAIMED = re.compile(r"(?i)user_metadata|unsafeMetadata|(?:cookie|header)[^;\n]{0,60}"
                      r"[\"'](?:x-)?(?:user[_-]?(?:id|email)|uid|email|role|is_?admin)[\"']"
                      r"|jwtDecode|jwt_decode|decodeJwt|jwt\.decode|localStorage")  # fmt: skip
NOT_A_VISITOR = {
    "body",
    "query",
    "params",
    "url",
    "id",
    "log",
    "file",
    "files",
    "headers",
    "locals",
}
NOT_A_VISITOR |= {
    "rawBody",
    "startTime",
    "error",
    "requestId",
    "session",
    "cookies",
    "method",
    "db",
}
# req.member = ..., c.set("sleeper", ...), fastify.decorateRequest("maker")
NOT_WHO = re.compile(
    r"(?i)\.(?:name|display_?name|avatar\w*|image|role|locale|full_?name|language)\b"
)
REMEMBERED = re.compile(
    r"\b(?:req(?:uest)?|res\.locals|ctx|context)\.(\w{1,40})\s?=(?!=)"
    r"|\bc(?:tx|ontext)?\.set\(\s?[\"'](\w{1,40})|\bdecorateRequest\(\s?[\"'](\w{1,40})"
)

# --- Words in a condition ---
ROLE = re.compile(
    r"(?i)(?:^|[._\[\"'?!])(?:\w{0,20}_?)?(?:roles?|permissions?|scopes?)(?:$|[\"'\]?!.)])"
    r"|\bclaims\.\w|(?<![a-z])(?:is|has)_?(?:super)?(?:admin|staff|moderator|superuser)"
)
IS_SPECIAL = re.compile(  # me.isVet, member.is_keeper, user.can_publish
    r"[?!]?\.(?:is|can)(?:_|(?=[A-Z]))\w{1,40}$|[?!]?\.(?:\w{0,20}(?:admin|staff|Admin|Staff))$"
)
FOR_EVERYONE = re.compile(
    r"(?i)active|verif|confirm|logged|signed|auth|anonym|valid|enabled|disabled|member|paid|plan"
    r"|subscri|premium|_?pro$|onboard|complete|expired|banned|blocked|suspend|delet|loading|empty"
    r"|error|success|ok$|accept|agree|token|grant|provider|content|file|mime|event|media|email"
    r"|billing|access|workspace|organi[sz]ation|team|password|found|new"
)
EVERYONES_ROLE = re.compile(
    r"(?i)^[\"'`](?:user|member|customer|client|buyer|guest|basic|free|reader|student|authenticated|visitor|banned"
    r"|blocked|public|anon|anonymous|pending)[\"'`]$"
)
ENV = re.compile(r"\bprocess\.env\b|\bDeno\.env\b|\bimport\.meta\.env\b|\benv\.[A-Z]")
ENV_KIND = re.compile(r"NODE_ENV|VERCEL_ENV|import\.meta\.env\.(?:DEV|PROD|MODE)")
FROM_CALLER = re.compile(
    r"(?i)header|searchParams|query|body|cookie|authorization|token|secret|key|signature|params"
)
PASSWORD = re.compile(r"(?i)passw|compare(?:Sync)?\(|bcrypt|argon|\bhash|\bpin\b|otp|code\b")
EMPTY = re.compile(r"null|undefined|false|0|\"\"|''|``|-1|\[\]|void 0")
LITERAL = re.compile(r"[\"'`][^\"'`$]*[\"'`]|\d+")
ID = re.compile(r"(?:(?<![a-z])(?:id|uid|sub|email|username)|I[dD]|Email|Name)[!)]*$")
OPERATOR = re.compile(r"[!=]==?|\s[<>]=?\s|\s(?:in|instanceof)\s")
PATHNAME = re.compile(
    r"\bpathname\b|\bnextUrl\b|\breq(?:uest)?\.(?:path|url|originalUrl)\b|\bpath\b"
)
ADDRESS = re.compile(r"[\"'`](/[^\"'`\n]{0,200})[\"'`]")
ONLY_METHOD = re.compile(r"\s*[\w.]{1,30}\bmethod\s?[!=]==?\s?[\"'][A-Z]+[\"']\s*")
METHOD_IS = re.compile(r"\bmethod\b")

# --- What happens next ---
EXITS = re.compile(
    r"\b(?:return|throw|redirect|permanentRedirect|notFound|forbidden|unauthorized)\b"
    r"|\.(?:status|code|redirect|sendStatus)\("
)
THROWS = re.compile(
    r"\bthrow\b|(?<![\w.])(?:redirect|permanentRedirect|notFound|forbidden|unauthorized)\("
)
ANSWERS = re.compile(  # Express, Fastify and Hono: a middleware that only returns lets people in
    r"\bthrow\b|\.(?:status|code|redirect|sendStatus|json|send|text|end)\(|\bredirect\(|\bResponse\b"
    r"|\bnext\(\s?[\w\"'`]|\breturn\s+\w[\w.]*\("
)
LETS_IN = re.compile(r"(?<![\w.])next\(\s?\)|\bNextResponse\.next\(|(?<![\w.])next\(\{")
BAD_INPUT = re.compile(r"\b(?:400|402|405|409|410|413|415|422|429|500|503)\b")
FORBIDDEN = re.compile(r"(?i)\b403\b|\bforbidden\b|permission-denied|not (?:allowed|authorized)")
UNAUTHORIZED = re.compile(r"(?i)\b401\b|\bunauthori[sz]ed\b|unauthenticated")
ERRORS = re.compile(
    r"(?i)^(?:\w*err(?:or)?|\w*response|denied|\w*denied|blocked|refus\w*|failure)$"
)

# --- Calls ---
CALL = re.compile(
    r"(?<![\w$.])((?:[A-Za-z_$][\w$]{0,60}[?!]?\.){0,3}[A-Za-z_$][\w$]{0,60})\s?(?:<[^<>()]{0,60}>)?(?=\()|<([A-Z]\w{0,80})"
)
LIST_METHOD = re.compile(
    r"(?:\.(?:map|filter|forEach|some|every|find|findIndex|flatMap|reduce|sort)"
    r"|\b(?:useEffect|useCallback|useMemo|setTimeout|setInterval|after|waitUntil))$"
)
KEYWORD = re.compile(
    r"^(?:async|if|for|while|switch|catch|return|function|await|typeof|new|super)$"
)
# Guards from a package, or in a file that BREAK can't find
ROLE_GUARD = re.compile(
    r"(?:require|ensure|assert|check|verify|enforce|authorize|guard|protect|restrict|only|with|is|has)"
    r"\w{0,30}(?:Admin|Role|Permission|Staff)|^(?:basicAuth|bearerAuth)$"
)
LOGIN_GUARD = re.compile(
    r"(?:require|ensure|with|protect|enforce|assert|verify|check|need|only)_?\w{0,10}"
    r"(?:Auth|User|Session|Login|SignedIn|LoggedIn|JWT|Jwt)"
    r"|^(?:authenticate|authenticated|expressjwt|jwt|passport\.authenticate|isAuthenticated"
    r"|isLoggedIn|authenticateToken|authMiddleware)$"
)
OWNER_GUARD = re.compile(r"\w{0,40}(?:[oO]wner|[oO]wns|[bB]elongs)\w{0,40}$|can[A-Z]\w{1,40}$"
                          r"|\w{0,40}(?:[aA]ccess|[mM]ember)\w{0,20}$")  # fmt: skip
PROTECT = re.compile(r"\b\w{0,20}(?:auth|Auth)(?:\(\))?\)?\.protect$")
AUTH_PROTECT = re.compile(r"\bauth\(\)\s*\)?\s*\.\s*protect(?=\()")  # (await auth()).protect()
DECORATED = r"\bdecorate\(\s?[\"']{}[\"']\s?,\s?"
MIDDLEWARE = re.compile(r"\bmiddleware\s?[:(]\s?\[([^\[\]]{0,500})\]")
NAME = re.compile(r"(?<![\w.$])[A-Za-z_$][\w$]{0,80}")
IF = re.compile(r"\bif\s?(?=\()")
ASSIGNED = re.compile(
    r"\b(?:const|let|var)\s+(\w{1,80}|\{(?:[^{}]|\{[^{}]{0,200}\}){0,500}\}|\[[^\[\]]{0,200}\])"
    r"(?:\s?:[^=\n;]{0,200})?\s?=(?![=>])\s*|(?<![\w.$?])(\w{1,80})\s=\s(?![=>])"
)
SQL = re.compile(r"(?i)[\"'`]\s{0,99}select\s|\.find\w{0,20}\(|\.select\(|\.get\(")
FILLED_IN = re.compile(r"\$\{([^{}]{1,200})\}")
WRAPPED = re.compile(r"[\s(!]*(?:await\s+)?[\s(]*(?:(?:Number|String|parseInt|Boolean)\()?\s*")
OWN_ID = re.compile(
    r"(?:(?<![a-z_])_?(?:id|uid|sub)[\"'`]?\s*[:,=]\s*|\b(?:findById|findByPk)\w*\(\s*|\.doc\(\s*)$"
)
PEOPLE = re.compile(
    r"(?i)[\"'`. ](?:\w{0,20}_)?(?:users?|profiles?|accounts?|sessions?|members?|roles?|customers?"
    r"|staff|admins?|people|persons?|players?|clients?|owners?|\w{0,20}roles)\b"
)
RETURN = re.compile(r"\breturn\b(?=[\s(!\[{])")

MAX_DEPTH = 5  # helpers in helpers
MAX_NESTED = 60  # brackets in brackets
MAX_LOOKS = 400  # in one function; these two only matter in hostile files
MAX_STEPS = 60_000  # for a whole repo


KEEPS_OUT = {"handler": EXITS, "guard": ANSWERS, "helper": THROWS, "answer": THROWS}
IS_ROLE_NAME = re.compile(r"(?i)\w{0,20}role[!?]?")
ROLE_ARGUMENT = re.compile(r"^[^()]{0,80}\([^()]{0,100}[\"'`]")
WRAPPER = re.compile(r"(?i)auth|protect|admin|user|action|session|procedure|staff|guard|secure")
REFUSED_PAGE = re.compile(  # return isAdmin ? <Panel /> : <Denied />
    r"null|undefined|\(?\s*<(?:Denied|Forbidden|Navigate|Redirect|NotFound|p>|Login|Sign)"
    r"|(?:res|reply|c)\.|redirect|notFound"
)
RETURN_CHOICE = re.compile(
    r"(?:\breturn\s*+(?:\(\s*+)?|=>\s*+)((?:[^;{}<>\n?]|\?\.|\?\?){1,200}?)\s\?\s"
)
ROLE_FILTER = re.compile(
    r"\.(?:eq|in|where)\(\s*[\"'](?:user_?)?role[\"']\s*,"
    r"|(?:from|collection)\(\s*[\"'](?:\w{0,20}_)?(?:staff|admins?|moderators?)[\"']\s*\)"
    r"|\b[pP]risma\.(?:staff|admin|moderator)\.find"
    r"|\b(?:where|WHERE)\b[^;]{0,200}\b(?:user_?)?role[\"]?\s?(?::|=|\bin\b)\s?[(\[]?\s?[\"'{]"
)
