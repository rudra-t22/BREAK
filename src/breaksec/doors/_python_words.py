"""The names that Python libraries and apps use for visitors, roles and the database."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from breaksec.checks.python import _tree as t
from breaksec.doors._door import Does, Opens
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, UNSURE, Gate

# The visitor
VISITOR = re.compile(
    r"^(flask_login\.(utils\.)?|flask_security\.(\w+\.)?|flask_jwt_extended\.|quart_auth\.)current_user$"
    r"|(^|\.)(request|context|websocket|connection)\.(state\.)?user$"
    r"|^(streamlit|st)\.(experimental_)?user$|^(flask\.)?g\.(user|current_user|person|member)$"
)
# These objects are there without a login too, so `if request.user` proves nothing.
_ALWAYS_THERE = re.compile(r"(^|\.)request\.user$|current_user$|^(streamlit|st)\.\w*user$")
GIVES_VISITOR = re.compile(
    r"(^|\.)(get_jwt_identity|get_jwt|get_user_from_request|verify_id_token|verify_session_cookie"
    r"|current_user|auth\.get_user|decode_token|verify_oauth2_token)$|(^|\.)jwt\.decode$"
)
CURRENT_USER = re.compile(
    r"(?i)^(get_|load_|require_)?(current|logged_in|authenticated)_?(user|account|member)$"
)
SESSION = re.compile(r"^(flask|quart)\.session$|(^|\.)request\.session$|(^|\.)session_state$")
PERSON_KEY = re.compile(
    r"(?i)user|(^|_)(uid|pid|id|sub|email|login|account|person)$|_id$|auth|logged|member|customer|student"
    r"|admin|role|staff|signed_?in|password_correct"
)
SIGN_IN_DATA = {"session", "cookies", "headers", "authorization", "token", "get_jwt_identity"}
NOT_A_PERSON = re.compile(
    r"(?i)cart|basket|team|tenant|event|organi[sz]ation|site|shop|theme|settings|db|conn|cur(sor)?$|start|time|locale|lang|form|nonce|csrf|request_id|trace"
)
TOKEN_WORD = re.compile(
    r"(?i)token|auth|api_?key|secret|session|signature|passw|credential|bearer|sid$|(^|\W)(key|pin|pw)(\W|$)"
)
TOKEN_SOURCE = re.compile(r"(^|\.)request\.(auth|authorization)$")
CODE_WORD = re.compile(r"(?i)token|code|secret|signature|uidb64|hash")
URL_CODE = re.compile(
    r"(?i)token|secret|signature|uidb64|hash|(invite|join|access|reset|verif\w{1,8}|activation)_?code|^key$"
)
COUPON = re.compile(
    r"(?i)^((gift|promo|invite|coupon|voucher|discount|join|claim|access)_?)?(code|coupon|voucher|token)$"
)
PERSON_MODEL = re.compile(
    r"(?i)^(auth_?)?(user|customer|member(ship)?|account|person|people|student|teacher|profile|employee"
    r"|staff|patient|client|resident|guest|admin|volunteer|get_user_model|team_?member)(s|_?model|_?profiles?)?$"
)
PERSON_FIELDS = {
    "email",
    "username",
    "user",
    "user_id",
    "sub",
    "auth_id",
    "account_id",
    "name",
    "login",
}
PERSON_FIELDS |= {
    "google_id",
    "firebase_uid",
    "supabase_id",
    "clerk_id",
    "external_id",
    "profile_id",
}

# Roles
ROLE = re.compile(
    r"(?i)admin|role|staff|superuser|super_user|perm(?!anent)|(^|_)groups?$|(^|_)(kind|type|position|rank)$"
    r"|privilege|moderator|manager|^can_|scopes?$|^has_(access|right)"
)
ORDINARY_ROLES = {
    "",
    "user",
    "member",
    "customer",
    "student",
    "patient",
    "client",
    "guest",
    "active",
}
ORDINARY_ROLES |= {
    "approved",
    "verified",
    "authenticated",
    "buyer",
    "free",
    "pro",
    "premium",
    "paid",
}
_ORDINARY = re.compile(
    r"(?i)active|authenticated|verified|confirmed|logged|login|approved|premium|subscri|(^|_)(pro|paid|plan)$"
    r"|(^|_)(id|uid|pid|sub|name|username|email|phone|address|avatar|status|language|balance|credits?|points|user"
    r"|account|person|customer|member|student|auth)$|_(id|at|on|count)$|signed|onboard|enabled|complete"
    r"|^get_|^to_dict$|^(data|key|value)$"
)
_NEGATIVE = re.compile(
    r"(?i)banned|blocked|disabled|deleted|suspended|locked|inactive|anonymous|expired|pending"
)
_ALLOW_LIST = re.compile(r"^[A-Z][A-Z0-9_]+$|settings|config|secrets|environ|getenv")

# Checks
CHECK_NAME = re.compile(
    r"(?i)log(ged)?_?in|signed_?in|auth(?!or(?!iz))|admin|perm|role|protect|guard|staff|access|allowed|owner|only"
    r"|current_?user|require"
)
CHECKS_TOKEN = re.compile(
    r"(^|\.)(jwt\.decode|decode_token|verify_id_token|verify_session_cookie|verify_oauth2_token"
    r"|verify_jwt_in_request|auth\.get_user|require_login)$"
)
CHECKS_SIGNATURE = re.compile(
    r"(^|\.)(construct_event|verify_webhook_signature|verify_webhook|Webhook\.verify|RequestValidator\.validate)$"
)
_ENDS = re.compile(r"(^|\.)(abort|stop|rerun|switch_page|_exit|sys\.exit|exit)$")
_REFUSES = {401, 403}

# The request itself
PARTS = {
    "method": re.compile(r"(^|\.)request\.method$"),
    "url": re.compile(
        r"(^|\.)request\.(path|path_info|full_path|url\.path)(\.(lower|rstrip|strip))?$"
    ),
    "endpoint": re.compile(r"(^|\.)(request\.endpoint|url_name|view_name)$"),
    "blueprint": re.compile(r"(^|\.)request\.blueprint$"),
    "action": re.compile(r"^self\.action$"),
}

# The database
SQL = re.compile(
    r"(?is)^\s*(with\b.{0,2000}?\)\s*)?(select|insert|update|delete|replace|truncate|drop)\b"
)
SQL_WHERE = re.compile(r"(\w{1,60})\s*=\s*(?:\?|%|:|\$|\{|$)")
SQL_TABLE = re.compile(r"(?i)\b(?:from|into|update)\s+[\"`]?(\w{1,60})")
SQL_DONE_BY = re.compile(
    r"(?i)\b(approved|updated|changed|modified|deleted|closed|reviewed)_by\s*="
)
DONE_BY = re.compile(
    r"(?i)(approved|updated|changed|modified|deleted|closed|reviewed|edited|handled|checked)_by(_id)?$"
)
COUNTER = re.compile(r"(?i)\bset\s+(\w{1,60})\s*=\s*\1\s*[+-]")
LOGS = re.compile(
    r"(?i)audit|(^|[\s._])\w{0,20}logs?([\s._]|entry|$)|log_?(entry|action|event)|LogEntry"
)
_READS = re.compile(
    r"^(all|first|one|one_or_none|scalars?|scalar_one|scalar_one_or_none|fetchone|fetchall|fetch|fetchrow|fetchval"
    r"|get_or_404|first_or_404|one_or_404|get_object_or_404|get_list_or_404|aget_object_or_404|paginate|stream|find"
    r"|find_one|aggregate|filter|filter_by|exclude|values|values_list|order_by|count|read_sql|read_sql_query|read_sql_table)$"
)
_DATA = re.compile(
    r"(^|\.)(objects|query|table|from_|collection|collections|session|db|conn|connection|database|cursor|cur|supabase"
    r"|select|mongo|document|reference|execute|exec|scalars|_default_manager|\w+_set|\w{0,20}_?(ref|collection|session|db))(\.|$)"
)
FAILS_WITHOUT = re.compile(r"_or_404$|(^|\.)objects\.(\w{1,40}\.){0,5}get$|\.(scalar_)?one$")
_CREATES = {
    "insert_one",
    "insert_many",
    "bulk_create",
    "get_or_create",
    "add_all",
    "acreate",
    "bulk_insert_mappings",
}
_CHANGES = {
    "update_one",
    "update_many",
    "replace_one",
    "find_one_and_update",
    "find_one_and_replace",
    "bulk_update",
}
_CHANGES |= {
    "update_or_create",
    "bulk_write",
    "bulk_save_objects",
    "aupdate",
    "asave",
    "set_password",
}
_DELETES = {
    "delete_one",
    "delete_many",
    "find_one_and_delete",
    "adelete",
    "drop_all",
    "delete_user",
}
_NOT_DATA = re.compile(
    r"(?i)(^|\.)(cache|caches|cookies|session_state|redis|requests|httpx|http|client|response|resp|messages|headers"
    r"|openai|stripe|logger|os|s3|figure|fig|plt|image|img|photo|picture|thumbnail|workbook|wb|pdf|buffer)(\.|$)"
)
_ROW = {"row", "mine", "visitor", "found", "coupon"}
CONVERSIONS = {
    "str",
    "int",
    "float",
    "UUID",
    "dict",
    "ObjectId",
    "loads",
    "strip",
    "removeprefix",
    "split",
}
CONVERSIONS |= {
    "replace",
    "lower",
    "encode",
    "model_dump",
    "PydanticObjectId",
    "partition",
    "list",
    "cast",
}


def has_no_login(name: str) -> bool:
    return bool(_ALWAYS_THERE.search(name))


def about_visitor(field: str | None, truth: bool, forbids: bool) -> Gate:
    """`if user.is_active`: a login. `if user.is_warden`: only certain people."""
    if field is None:
        return OPEN
    if _NEGATIVE.search(field):  # `if user.is_anonymous: abort(401)`
        return LOGIN if "anonymous" in field.lower() and not truth else OPEN
    if not truth:
        return OPEN
    if ROLE.search(field):
        return CERTAIN
    if not field or _ORDINARY.search(field):
        return LOGIN
    # Any other yes-or-no detail: is_warden, or `if not person["organiser"]: abort(403)`
    return CERTAIN if forbids or field.startswith("is_") else UNSURE


def visitor_equals(field: str, other: ast.expr, other_kind: str) -> Gate:
    """user.role == "warden", user.email in ADMINS, user.id == order.user_id"""
    texts = {t.text_of(n).lower() for n in ast.walk(other)} - {""}
    name = t.dotted(other).split(".")[-1]
    if texts:
        if texts & ORDINARY_ROLES or re.search(r"(?i)status|plan|tier|language", field):
            return LOGIN
        return CERTAIN
    if ROLE.search(field):
        if name.lower() in ORDINARY_ROLES:  # Role.CUSTOMER
            return LOGIN
        return (
            CERTAIN
            if _ALLOW_LIST.search(t.dotted(other)) or name[:1].isupper() or not (other_kind)
            else UNSURE
        )
    if isinstance(other, ast.Constant) or any(map(_ALLOW_LIST.search, [t.dotted(other), name])):
        return CERTAIN
    if other_kind in ("row", "mine", "found") or isinstance(other, ast.Tuple | ast.List | ast.Set):
        return Gate(Opens.ACCOUNT, True)
    # `user.id == user_id` with a number from the address: only the visitor's own page
    return Gate(Opens.ACCOUNT, bool(re.search(r"(?i)id$|^email$|^username$|^sub$|^$", field)))


def is_secret(node: ast.expr) -> bool:
    """settings.API_KEY, os.environ["CRON_SECRET"], API_KEY, st.secrets["password"]"""
    found = words(node)
    place = r"settings|config|environ|getenv|secrets|(^|\s)[A-Z][A-Z0-9_]+(\s|$)"
    return bool(re.search(place, found) and TOKEN_WORD.search(found.replace("_", " _ ")))


def words(node: ast.AST) -> str:
    """All names and texts in this code."""
    return " ".join([*sorted(t.names(node)), *filter(None, map(t.text_of, ast.walk(node)))])[:2000]


def ends_request(node: ast.expr) -> bool:
    """abort(404), st.stop()"""
    node = node.value if isinstance(node, ast.Await) else node
    return isinstance(node, ast.Call) and bool(_ENDS.search(t.dotted(node.func)))


def forbids(nodes: Iterable[ast.AST]) -> bool:
    """Is this the answer "403, you are not allowed to"?"""
    return any(
        (isinstance(n, ast.Constant) and n.value == 403)
        or (
            isinstance(n, ast.Attribute | ast.Name)
            and re.search(r"403|PermissionDenied|Forbidden", t.dotted(n))
        )
        for n in nodes
    )


def refuses(nodes: Iterable[ast.AST]) -> bool:
    """Is there any place that sends people away: 401, 403 or the login page?"""
    for n in nodes:
        if isinstance(n, ast.Constant) and n.value in _REFUSES:
            return True
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            if re.search(r"(?i)log_?in|sign_?in", n.value[:100]) and " " not in n.value.strip():
                return True
        if isinstance(n, ast.Name | ast.Attribute):
            if re.search(
                r"40[13]|PermissionDenied|Forbidden|Unauthorized|redirect_to_login|(?i:login_(redirect|url))",
                t.dotted(n),
            ):
                return True
    return False


def sql_text(node: ast.AST) -> str:
    """The SQL in "select ..", text("select ..") or f"select .. {x}"."""
    if isinstance(node, ast.Call):
        return sql_text(node.args[0]) if node.args and t.dotted(node).endswith("text") else ""
    if isinstance(node, ast.JoinedStr):
        return "".join(t.text_of(v) or "{}" for v in node.values)
    if isinstance(node, ast.BinOp):
        return sql_text(node.left)
    return t.text_of(node)


def reads(call: ast.Call) -> bool:
    name = t.dotted(call.func)
    last = name.split(".")[-1]
    if _NOT_DATA.search(name):
        return False
    if last.endswith("_or_404") or last.startswith("read_sql"):
        return True
    if last == "get":  # Order.objects.get(..), db.get(Order, 5), collection("x").document(y).get()
        if re.search(r"(^|\.)(objects|query|document|collection|where)\.", name):
            return True
        return len(call.args) > 1 and t.dotted(call.args[0]).split(".")[-1][:1].isupper()
    if last in ("scalars", "scalar", "stream", "paginate", "find", "find_one", "count_documents"):
        return "." in name
    if last in ("select", "exec", "execute", "query", "fetch", "fetchrow", "fetchval", "raw"):
        return "." in name and bool(_DATA.search(name))
    return bool(_READS.match(last) and _DATA.search(name))


def does(call: ast.Call, receiver: str, sql: str) -> Does | None:
    """What this call does with stored data. `receiver` is what the thing before the dot holds."""
    name = t.dotted(call.func)
    last = name.split(".")[-1]
    data = receiver in _ROW or bool(_DATA.search(name.rpartition(".")[0]))
    if last in (
        "execute",
        "executemany",
        "exec",
        "execute_sql",
        "fetch",
        "fetchrow",
        "fetchval",
        "scalars",
        "scalar",
        "query",
        "run",
        "executescript",
        "raw",
    ):
        first = t.dotted(call.args[0]).split(".")[0] if call.args else ""
        verb = (SQL.match(sql)[2] if sql else first).lower()
        if verb in ("delete", "truncate", "drop"):
            return Does.DELETES
        if verb in ("insert", "update", "replace"):
            return Does.CHANGES
        return Does.READS if verb == "select" or reads(call) else None
    if last in _DELETES:
        return Does.DELETES
    if last in _CHANGES | _CREATES:
        return Does.CHANGES
    if _NOT_DATA.search(name):
        return None
    if last in ("delete", "remove") and (last == "delete" and "." in name or receiver in _ROW):
        # Taking a person out of a list is a change, not a loss of the row.
        return Does.DELETES if last == "delete" else Does.CHANGES
    commit = t.keyword(call, "commit")
    if last == "save" and isinstance(commit, ast.Constant) and not commit.value:
        return None  # form.save(commit=False)
    if last == "save" and "." in name:
        return Does.CHANGES
    if last in ("insert", "upsert", "update", "set", "add", "create", "merge") and data:
        return Does.CHANGES
    if last == "rpc" and "." in name:
        what = t.text_of(call.args[0]) if call.args else ""
        return (
            Does.READS
            if re.match(r"(?i)(get|list|search|count|find|match)_", what)
            else Does.CHANGES
        )
    return Does.READS if reads(call) else None


def adds(links: list[ast.Call], kinds: list[str], sql: str) -> bool:
    """Does this add a new row? Then no row of another person is changed."""
    last = {t.dotted(link.func).split(".")[-1] for link in links}
    if sql:
        return sql.lstrip().startswith("insert")
    if last & (_CREATES | {"insert", "create", "upsert", "rpc"}):
        return True
    return bool(last & {"add", "save"}) and not {"row", "found", "coupon"} & set(kinds)


def counts(links: list[ast.Call]) -> bool:
    """update(stock=F("stock") - 1)"""
    return any(
        k.value and any(isinstance(n, ast.Call) and t.dotted(n) == "F" for n in ast.walk(k.value))
        for link in links
        for k in link.keywords
    )


def only_words(node: ast.expr | None) -> bool:
    """Is this answer the same for everybody, such as render(request, "login.html")?"""
    if node is None:
        return True
    names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
    if isinstance(node, ast.Call):
        names -= {t.dotted(node.func).split(".")[0], "request"}
    return not names - {"jsonify", "JSONResponse", "Response", "_", "status"}


def sends_away(node: ast.expr | None) -> bool:
    """redirect(..), ("no", 401), HttpResponseForbidden()"""
    if isinstance(node, ast.Tuple):
        return any(
            isinstance(e, ast.Constant) and isinstance(e.value, int) and e.value >= 400
            for e in node.elts
        )
    if not isinstance(node, ast.Call):
        return False
    name = t.dotted(node.func).split(".")[-1]
    status = next(
        (k.value for k in node.keywords if k.arg in ("status", "status_code", "code")), None
    )
    if isinstance(status, ast.Constant) and isinstance(status.value, int) and status.value >= 400:
        return True
    return bool(
        re.search(
            r"(?i)redirect|abort|forbidden|unauthorized|notfound|badrequest|no_permission|error",
            name,
        )
    )
