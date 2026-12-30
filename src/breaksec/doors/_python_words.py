"""The names that Python libraries and apps use for visitors, roles and the database."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from breaksec.checks.python import _tree as t
from breaksec.doors._door import Does
from breaksec.doors._python_gate import CERTAIN, LOGIN, OPEN, PERSONAL, UNSURE, Gate

# The visitor
VISITOR = re.compile(
    r"^(flask_login|flask_security|flask_jwt_extended|quart_auth)\.(\w+\.)?current_user$"
    r"|(^|\.)(request|context|websocket|connection)\.(state\.)?user$"
    r"|^(streamlit|st)\.(experimental_)?user$|^(flask\.)?g\.(user|current_user|person|member)$"
)
# These objects are there without a login too, so `if request.user` proves nothing.
ALWAYS_THERE = re.compile(r"(^|\.)request\.user$|current_user$|^(streamlit|st)\.\w*user$")
GIVES_VISITOR = re.compile(
    r"(^|\.)(get_jwt_identity|get_jwt|current_user|auth\.get_user|decode_token"
    r"|verify_id_token|verify_session_cookie|verify_oauth2_token)$|(^|\.)jwt\.decode$"
)
CHECKS_TOKEN = re.compile(  # these stop with an error if the token is wrong
    r"(^|\.)(jwt\.decode|decode_token|verify_id_token|verify_session_cookie|verify_oauth2_token"
    r"|verify_jwt_in_request|auth\.get_user|require_login)$"
)
CHECKS_SIGNATURE = re.compile(
    r"(^|\.)(construct_event|verify_webhook_signature|Webhook\.verify|RequestValidator\.validate)$"
)
CURRENT_USER = re.compile(
    r"(?i)^(get_|load_|require_)?(current|logged_in|authenticated)_?(user|account|member)$"
)
SESSION = re.compile(r"^(flask|quart)\.session$|(^|\.)request\.session$|(^|\.)session_state$")
PERSON_KEY = re.compile(
    r"(?i)user|(^|_)(uid|pid|id|sub|email|login|account|person)$|_id$|auth|logged|member|customer"
    r"|student|admin|role|staff|signed_?in|password_correct"
)
NOT_A_PERSON = re.compile(
    r"(?i)cart|basket|team|tenant|event|organi[sz]ation|site|shop|theme|settings|db|conn|cur(sor)?$"
    r"|start|time|locale|lang|form|nonce|csrf|request_id|trace"
)
SIGN_IN_DATA = {"session", "cookies", "headers", "authorization", "token", "get_jwt_identity"}
TOKEN_WORD = re.compile(
    r"(?i)token|auth|api_?key|secret|session|signature|passw|credential|bearer|sid$"
    r"|(^|\W)(key|pin|pw)(\W|$)"
)
URL_CODE = re.compile(
    r"(?i)<(\w*(token|secret|signature|uidb64|hash)\w*|key|(invite|join|access|reset|verif\w*)_?code)>"
)
PERSON_MODEL = re.compile(
    r"(?i)^(user|customer|member|account|person|people|student|teacher|profile|employee|staff|patient"
    r"|client|resident|guest|admin|volunteer|get_user_model)(s|_?model|_?profiles?)?$"
)
PERSON_FIELD = re.compile(r"^(email|username|name|login|sub|user|(\w{1,20}_)?u?id)$")
CONVERSIONS = re.compile(
    r"^(str|int|float|UUID|dict|list|cast|(Pydantic)?ObjectId|loads|strip|removeprefix|split"
    r"|partition|replace|lower|encode|model_dump)$"
)

# Roles
ROLE = re.compile(
    r"(?i)admin|role|staff|super_?user|perm(?!anent)|(^|_)groups?$|(^|_)(kind|type|position|rank)$"
    r"|privilege|moderator|manager|^can(_|$)|scopes?$|^has_(access|right)"
)
ORDINARY_ROLES = set(
    "user member customer student patient client guest active approved verified authenticated"
    " buyer free pro premium paid".split()
)
_ORDINARY = re.compile(
    r"(?i)active|authenticated|verified|confirmed|logged|login|approved|premium|subscri|signed"
    r"|onboard|enabled|complete|(^|_)(pro|paid|plan|id|uid|pid|sub|name|username|email|phone|address"
    r"|avatar|status|language|balance|credits?|points|user|account|person|customer|member|student"
    r"|auth)$|_(at|on|count)$|^get_|^to_dict$|^(data|key|value)$"
)
_NEGATIVE = re.compile(
    r"(?i)banned|blocked|disabled|deleted|suspended|locked|inactive|anonymous|expired|pending"
)
_FIXED = re.compile(r"^[A-Z][A-Z0-9_]+$|settings|config|secrets|environ|getenv")  # ADMIN_EMAILS

# Checks
CHECK_NAME = re.compile(
    r"(?i)log(ged)?_?in|signed_?in|auth(?!or(?!iz))|admin|perm|role|protect|guard|staff|access"
    r"|allowed|owner|only|current_?user|require"
)
_REFUSES = re.compile(
    r"40[13]|PermissionDenied|(?i:forbidden|unauthori[sz]ed|redirect_to_login|login_(redirect|url))"
)
_FORBIDS = re.compile(r"403|PermissionDenied|(?i:forbidden)")
_ENDS = re.compile(r"(^|\.)(abort|stop|rerun|switch_page|exit)$")
_SENDS_AWAY = re.compile(r"(?i)redirect|abort|forbidden|unauthori[sz]ed|notfound|badrequest|error")

# The database
SQL = re.compile(
    r"(?is)^\s*(with\b.{0,2000}?\)\s*)?(select|insert|update|delete|replace|truncate|drop)\b"
)
SQL_WHERE = re.compile(r"(\w{1,60})\s*=\s*(?:\?|%|:|\$|\{|$)")
SQL_TABLE = re.compile(r"(?i)\b(?:from|into|update)\s+[\"`]?(\w{1,60})")
DONE_BY = re.compile(  # who approved it is not who owns it
    r"(?i)(approved|updated|changed|modified|deleted|closed|reviewed|edited|handled|checked)_by"
    r"(_id)?(\s*=|$)"
)
LOGS = re.compile(r"(?i)audit|(^|[\s._])\w{0,20}logs?([\s._]|entry|$)|log_?(entry|action|event)")
_DATA = re.compile(
    r"(^|\.)(objects|query|table|from_|session|db|conn|connection|database|cursor|cur|supabase|mongo"
    r"|document|reference|execute|exec|scalars|_default_manager|\w+_set"
    r"|\w{0,20}_?(ref|collections?|session|db))(\.|$)"
)
_NOT_DATA = re.compile(
    r"(?i)(^|\.)(caches?|cookies|session_state|redis|requests|httpx|http|client|response|resp"
    r"|messages|headers|openai|stripe|logger|os|s3|fig(ure)?|plt|image|img|photo|picture|thumbnail"
    r"|workbook|wb|pdf|buffer)(\.|$)"
)
_READS = re.compile(
    r"^(all|first|one|one_or_none|scalars?|scalar_one|scalar_one_or_none|fetch\w{0,5}|paginate|stream"
    r"|find|find_one|aggregate|filter|filter_by|exclude|values|values_list|order_by|count"
    r"|count_documents|select|raw)$"
)
_RUNS_SQL = re.compile(r"^(execute\w{0,6}|exec|fetch(row|val)?|scalars?|query|run|raw)$")
_DELETES = re.compile(r"^(a?delete|delete_one|delete_many|find_one_and_delete|drop_all)$")
_CHANGES = re.compile(
    r"^(insert_one|insert_many|update_one|update_many|replace_one|find_one_and_(update|replace)|asave"
    r"|bulk_\w{1,30}|add_all|acreate|aupdate|get_or_create|update_or_create|create_user|set_password)$"
)
_CHANGES_DATA = re.compile(r"^(insert|upsert|update|set|add|create|merge|remove)$")


def last(node: ast.AST | None) -> str:
    """`get` in Order.objects.get(pk=5)"""
    return t.dotted(node).split(".")[-1] if node else ""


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
    name = t.dotted(other)
    fixed = _FIXED.search(name) or _FIXED.search(last(other))
    if texts and not fixed:
        ordinary = texts & ORDINARY_ROLES or re.search(r"(?i)status|plan|tier|language", field)
        return LOGIN if ordinary else CERTAIN
    if ROLE.search(field):
        if last(other).lower() in ORDINARY_ROLES:  # Role.CUSTOMER
            return LOGIN
        return CERTAIN if fixed or last(other)[:1].isupper() or not other_kind else UNSURE
    if fixed or isinstance(other, ast.Constant):
        return CERTAIN
    # `user.id == user_id` with a number from the address: only the visitor's own page
    return PERSONAL if other_kind or re.search(r"(?i)id$|^(email|username|sub|)$", field) else LOGIN


def is_secret(node: ast.expr) -> bool:
    """settings.API_KEY, os.environ["CRON_SECRET"], API_KEY, st.secrets["password"]"""
    found = words(node)
    place = r"settings|config|environ|getenv|secrets|(^|\s)[A-Z][A-Z0-9_]+(\s|$)"
    return bool(re.search(place, found) and TOKEN_WORD.search(found.replace("_", " _ ")))


def words(node: ast.AST) -> str:
    """All names and texts in this code."""
    return " ".join([*sorted(t.names(node)), *filter(None, map(t.text_of, ast.walk(node)))])[:2000]


def only_ordinary(call: ast.AST) -> bool:
    """require_role("customer") lets every customer in."""
    texts = {t.text_of(n).lower() for n in ast.walk(call)} - {""}
    return bool(texts) and texts <= ORDINARY_ROLES


def ends_request(node: ast.expr) -> bool:
    """abort(404), st.stop()"""
    return bool(_ENDS.search(t.dotted(node))) and any(isinstance(n, ast.Call) for n in t.walk(node))


def forbids(nodes: Iterable[ast.AST]) -> bool:
    """Is this the answer "403, you are not allowed to"?"""
    return any(
        _FORBIDS.search(t.dotted(n))
        if isinstance(n, ast.Name | ast.Attribute)
        else isinstance(n, ast.Constant) and n.value == 403
        for n in nodes
    )


def refuses(nodes: Iterable[ast.AST]) -> bool:
    """Is there any place that sends people away: 401, 403 or the login page?"""
    for n in nodes:
        if isinstance(n, ast.Name | ast.Attribute) and _REFUSES.search(t.dotted(n)):
            return True
        if isinstance(n, ast.Constant) and n.value in (401, 403):
            return True
        if re.fullmatch(r"(?i)[\w./:-]*(log|sign)[_-]?in[\w./?=-]*", t.text_of(n)[:100]):
            return True
    return False


def sql_text(node: ast.AST) -> str:
    """The SQL in "select ..", text("select ..") or f"select .. {x}"."""
    if isinstance(node, ast.Call):
        return sql_text(node.args[0]) if node.args and last(node) == "text" else ""
    if isinstance(node, ast.JoinedStr):
        text = "".join(t.text_of(v) or "{}" for v in node.values)
    else:
        text = t.text_of(node.left if isinstance(node, ast.BinOp) else node)
    return text if SQL.match(text) else ""


def reads(call: ast.Call) -> bool:
    name = t.dotted(call.func)
    if _NOT_DATA.search(name):
        return False
    if last(call).endswith("_or_404") or last(call).startswith("read_sql"):
        return True
    if last(call) == "get":  # Order.objects.get(..), db.get(Order, 5), document("x").get()
        if re.search(r"(^|\.)(objects|query|document|collection|where)\.", name):
            return True
        return len(call.args) > 1 and last(call.args[0])[:1].isupper()
    return "." in name and bool(_READS.match(last(call)) and _DATA.search(name))


def does(call: ast.Call, on_row: bool, sql: str) -> Does | None:
    """What this call does with stored data. `on_row`: the thing before the dot is a row."""
    before, _, name = t.dotted(call.func).rpartition(".")
    if _RUNS_SQL.match(name) and call.args:
        verb = (SQL.match(sql)[2] if sql else t.dotted(call.args[0]).split(".")[0]).lower()
        if verb in ("delete", "truncate", "drop"):
            return Does.DELETES
        if verb in ("insert", "update", "replace"):
            return Does.CHANGES
        return Does.READS if verb == "select" or reads(call) else None
    if _CHANGES.match(name):
        return Does.CHANGES
    if not before or _NOT_DATA.search(before):
        return Does.READS if reads(call) else None
    if _DELETES.match(name):
        return Does.DELETES
    commit = t.keyword(call, "commit")
    if name == "save" and not (isinstance(commit, ast.Constant) and not commit.value):
        return Does.CHANGES  # but form.save(commit=False) stores nothing
    if _CHANGES_DATA.match(name) and (on_row or _DATA.search(before)):
        return Does.CHANGES
    if name == "rpc" and call.args:
        ready = re.match(r"(?i)(get|list|search|count|find|match)_", t.text_of(call.args[0]))
        return Does.READS if ready else Does.CHANGES
    return Does.READS if reads(call) else None


def only_words(node: ast.expr | None) -> bool:
    """Is this answer the same for everybody, such as render(request, "login.html")?"""
    names = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} if node else set()
    if isinstance(node, ast.Call):
        names -= {t.dotted(node.func).split(".")[0], "request"}
    return not names - {"jsonify", "JSONResponse", "Response", "_", "status"}


def sends_away(node: ast.expr | None) -> bool:
    """redirect(..), ("no", 401), HttpResponseForbidden()"""
    if isinstance(node, ast.Tuple):
        numbers = node.elts
    elif isinstance(node, ast.Call):
        numbers = [k.value for k in node.keywords if k.arg in ("status", "status_code", "code")]
    else:
        return False
    values = [n.value for n in numbers if isinstance(n, ast.Constant)]
    return bool(_SENDS_AWAY.search(last(node))) or any(
        isinstance(v, int) and v >= 400 for v in values
    )
