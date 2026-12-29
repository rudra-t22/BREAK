"""Threats 1 and 2: admin pages without a check, and records that anyone can open by number.

Precision first: any sign of a check keeps BREAK quiet. A check can be in another file (a
blueprint's before_request, a router's dependencies), so this is not a Semgrep rule.
"""

from __future__ import annotations

import ast
import re
from dataclasses import replace

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Label, Repo

# Names that show that the code looks at who is asking.
_AUTH = re.compile(
    r"(?i)auth(?!or(?!iz))|log(?:ged)?_?in|current_?user|is_?admin|is_?staff|superuser|perm|require_?role|token"
    r"|api_?key|password|passwd|verify|require|protect|guard|credential|admin_?user|admin_?only"
    r"|check_?admin|staff|(?-i:Admin|^current)|^(?-i:session)$|^cookies$|^HTTP_40[13]"
)
_WHO = re.compile(r"(?i)user|owner|author|session|member|account_id|customer|tenant|perm|^g$")
# Decorators that change how a page is served, but don't check who is asking.
_NO_CHECK = {"csrf_exempt", "require_http_methods", "require_GET", "require_POST", "cache_page"}
_NO_CHECK |= {"never_cache", "cached", "cross_origin", "limit"}
_DJANGO_CHECK = re.compile(r"(?i)is_staff|is_superuser|has_perm|groups|permission|admin")
_PRIVATE = re.compile(
    r"(?i)order|invoice|message|document|payment|booking|ticket|note|receipt|address"
    r"|subscription|cart|transaction|report|upload|chat|conversation|expense|appointment"
)
# Checks that only prove that somebody is logged in, not who they are.
_LOGIN = {"login_required", "fresh_login_required", "jwt_required", "auth_required"}
_LOGIN |= {"requires_auth", "require_login"}
_LOGIN_DEPENDS = re.compile(
    r"(?i)^((get|require)_)?(current_|authenticated_)?(active_)?user(_id)?$|^require_login$"
)
_ROLE = re.compile(
    r"(?i)admin|role|staff|superuser|perm|owner|check|verify|ensure|allow|authori[sz]|forbid"
    r"|^can_|^HTTP_403"
)
_ROLE_INSIDE = re.compile(r"(?i)admin|role|staff|superuser|perm|forbid|HTTP_403")
_CALLER = {"current_user", "session", "g", "user"}
# Tables of people, and the details that must not be public.
_PEOPLE = re.compile(r"(User|Customer|Patient|Client|Member|Account|Subscriber)s?")
_PII = re.compile(r"(?i)e_?mail|phone|password|address|birth|salary|passport|\bssn\b")
_SIGNS = re.compile(
    r"(?i)current_?user|^session$|^user_id$|token|api_?key|auth|is_?admin|is_?staff|superuser"
    r"|perm|^cookies$|^headers$|^g$|abort|HTTP_40[13]"
)
_OWNER_FIELD = {"user", "owner", "author", "user_id", "owner_id", "author_id", "created_by"}
_OWNER_FIELD |= {"patient", "customer"}
_TABLE = re.compile(
    r"(?i)create table (?:if not exists )?[\"`]?(\w{1,60})[\"`]?\s*\(([^;]{0,2000})"
)
_SQL = re.compile(r"(?is)\s*(select\b.{0,500}?\bfrom|update|delete\s+from)\s+(\w{1,60})")
_SQL_OWNER = re.compile(r"(?i)user|owner|author|member|tenant|account|customer|created_by")
_PUBLIC = re.compile(r"(?i)publi|visib|shared")
_PARAM = re.compile(r"[<{](?:\w{1,20}:)?(\w{0,60}(?:id|pk))(?::\w{1,20})?[>}]", re.IGNORECASE)


# These words are also in code that only makes a user: User(password=hash_password(password))
_SETS_PASSWORD = re.compile(
    r"(?i)^(?:(?:hashed_?|new_|raw_|plain_)?passw(?:or)?d(?:_?hash(?:ed)?)?"
    r"|(?:set|make|hash|encrypt|(?:get|generate|create)_passw(?:or)?d)_(?:passw(?:or)?d|hash))$"
)
_ENDS_REQUEST = re.compile(r"(?i)abort|require|verify|check|ensure|protect|validate|enforce")


def _can_refuse(hook: t.Function) -> bool:
    """Can this hook stop a request? One that only loads the user protects nothing."""
    for node in t.walk(hook):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Return) and node.value:
            passes = isinstance(node.value, ast.Await) or "call_next" in t.names(node.value)
            empty = isinstance(node.value, ast.Constant) and node.value.value is None
            # `return response` at the end of a middleware only passes the answer on.
            if not (passes or empty or isinstance(node.value, ast.Name)):
                return True
        if isinstance(node, ast.Constant) and node.value in (401, 403):
            return True
        if isinstance(node, ast.Call) and _ENDS_REQUEST.search(t.dotted(node.func).split(".")[-1]):
            return True
    return False


def _compared(function: t.Function) -> set[str]:
    """The names in `a == b`, `a != b` and compare_digest(a, b)."""
    found = set()
    for node in t.walk(function):
        equal = isinstance(node, ast.Compare) and isinstance(node.ops[0], ast.Eq | ast.NotEq)
        if equal or (isinstance(node, ast.Call) and t.dotted(node).endswith("compare_digest")):
            found |= t.names(node)
    return found


def _guarded(trees: list) -> tuple[set[str], dict[str, str]]:
    """Apps, blueprints and routers that check every request; and their address prefix."""
    guarded, prefixes = set(), {}
    for path, _, tree in trees:
        stem = path.rsplit("/", 1)[-1][:-3]
        defined = {f.name: f for f in t.functions(tree)}
        for node in t.everything(tree):
            if isinstance(node, t.Function):
                for d in node.decorator_list:
                    name = t.dotted(d)
                    is_hook = name.endswith(("before_request", "before_app_request", "middleware"))
                    looks = is_hook and any(_AUTH.search(n) for n in t.names(node) | {node.name})
                    if looks and _can_refuse(node):
                        guarded.add(name.split(".")[0])
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                owner = t.dotted(node.targets[0])
                prefix = t.keyword(node.value, "prefix") or t.keyword(node.value, "url_prefix")
                if prefix:
                    prefixes[owner] = t.text_of(prefix)
                if t.keyword(node.value, "dependencies"):
                    guarded.add(owner)
            elif isinstance(node, ast.Call):
                name = t.dotted(node.func)
                if name.endswith(("include_router", "register_blueprint")) and node.args:
                    target = t.dotted(node.args[0])
                    # include_router(admin.router, ...): also remember the file's name.
                    keys = {target, target.split(".")[0]}
                    if target.endswith(".router"):
                        keys = {target.split(".")[-2] + ".py"}
                    if t.keyword(node, "dependencies"):
                        guarded |= keys
                    prefix = t.keyword(node, "prefix") or t.keyword(node, "url_prefix")
                    if prefix:
                        prefixes.update(dict.fromkeys(keys, t.text_of(prefix)))
                elif name.endswith("before_request") and node.args:
                    hook = defined.get(t.dotted(node.args[0]))
                    named = _AUTH.search(t.dotted(node.args[0]))
                    looks = named or (hook and any(_AUTH.search(n) for n in t.names(hook)))
                    if looks and (not hook or _can_refuse(hook)):
                        guarded.add(name.split(".")[0])
                elif name.endswith("add_middleware") and node.args:
                    if _AUTH.search(t.dotted(node.args[0])):
                        guarded.add(name.split(".")[0])
        if "router" in guarded:
            guarded.remove("router")
            guarded.add(f"{stem}:router")
        if "router" in prefixes:
            prefixes[f"{stem}:router"] = prefixes.pop("router")
    return guarded, prefixes


def _checks_caller(function: t.Function, route_calls: list[ast.Call]) -> bool:
    for d in function.decorator_list:
        if d not in route_calls and t.dotted(d).split(".")[-1] not in _NO_CHECK:
            return True
    if any(t.keyword(call, "dependencies") for call in route_calls):
        return True
    # The body and the parameters, including Depends(...) and types such as CurrentUser.
    used = set()
    for node in [function.args, *function.body]:
        used |= t.names(node)
    if any(a.arg == "session" for a in function.args.args):
        used.discard("session")  # FastAPI: the database session, not the visitor's
    if any(map(_SETS_PASSWORD.match, used)):
        compared = _compared(function)
        used = {name for name in used if name in compared or not _SETS_PASSWORD.match(name)}
    return any(_AUTH.search(name) for name in used)


def _admin_finding(path: str, line: int, message: str) -> Finding:
    guidance = (
        "Check on the server that the visitor is logged in AND is an admin, before doing "
        "anything: a decorator such as @admin_required in Flask, Depends(require_admin) in "
        "FastAPI, or @staff_member_required in Django. Hiding the link is not enough."
    )
    cwe = "CWE-862: Missing Authorization"
    owasp = "API5:2023 Broken Function Level Authorization"
    return t.finding("t01.python-unprotected-admin", path, line, message, guidance, cwe, owasp)


_NO_ADMIN_CHECK = (
    "This admin page or route does not check who is asking, so anyone who types its address "
    "can use it."
)


_LOGIN_ONLY = (
    "This admin page or route only checks that the visitor is logged in, never that they are "
    "an admin, so every signed-up user can use this."
)


def _django_views(trees: list) -> list[Finding]:
    """Views that urls.py serves under an address with "admin" in it."""
    wanted: dict[str, str] = {}  # view name -> address
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.Call) and t.dotted(node.func) in ("path", "re_path"):
                url = t.text_of(node.args[0]) if node.args else ""
                view = node.args[1] if len(node.args) > 1 else None
                if isinstance(view, ast.Call) and t.dotted(view).endswith(".as_view"):
                    view = view.func.value
                if "admin" in url.lower() and isinstance(view, ast.Name | ast.Attribute):
                    if not re.search(r"(?i)log_?in|log_?out|admin\.site", url + t.dotted(view)):
                        wanted[t.dotted(view).split(".")[-1]] = url
    findings = []
    for path, _, tree in trees:
        if "django" not in _imports(tree) and "views" not in path:
            continue
        for node in tree.body:
            if not isinstance(node, t.Function | ast.ClassDef) or node.name not in wanted:
                continue
            decorators = {t.dotted(d).split(".")[-1] for d in node.decorator_list}
            bases = [t.dotted(b) for b in getattr(node, "bases", [])]
            if decorators - _NO_CHECK - {"login_required"}:
                continue
            if any(b.endswith("Mixin") for b in bases):
                continue
            if any(_DJANGO_CHECK.search(name) for name in t.names(node)):
                continue
            message = (
                "This admin view does not check that the visitor is an admin, so anyone who "
                "finds the address (or any signed-up user) can use it."
            )
            findings.append(_admin_finding(path, node.lineno, message))
    return findings


def _imports(tree: ast.Module) -> str:
    modules = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            modules.append(node.module or "")
        elif isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
    return " ".join(modules)


def _owned(repo: Repo, trees: list) -> set[str]:
    """Models and SQL tables whose rows belong to a user."""
    owned = set()
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.Assign | ast.AnnAssign):
                        targets = getattr(item, "targets", None) or [item.target]
                        if {t.dotted(x) for x in targets} & _OWNER_FIELD:
                            owned.add(node.name)
    for text in repo.files.values():
        for table, columns in _TABLE.findall(text):
            if re.search(r"(?i)\b(user|owner|author)_id\b|\bcreated_by\b", columns):
                owned.add(table.lower())
    return owned


def _sql(value: ast.expr) -> str:
    """The SQL in execute("select ..") or execute(text("select .."))."""
    if isinstance(value, ast.Call):
        return t.text_of(value.args[0]) if value.args else ""
    return t.text_of(value)


def _lookup(function: t.Function, params: set[str]) -> tuple[ast.Call, str, bool] | None:
    """The first call that loads a record by an id from the address: (call, model, is SQL)."""
    for node in t.walk(function):
        if not isinstance(node, ast.Call):
            continue
        name = t.dotted(node.func)
        last = name.split(".")[-1]
        values = [*node.args, *(k.value for k in node.keywords)]
        if last == "execute" and len(values) > 1:
            sql = _sql(values[0])
            found = _SQL.match(sql)
            where = sql.lower().partition(" where ")[2]
            if not found or "id" not in where or _SQL_OWNER.search(where):
                continue
            if _SQL_OWNER.search(found[2]):  # a public profile reads the users table
                continue
            values, model = values[1:], found[2].lower()
        elif last in ("get", "get_or_404", "filter", "filter_by", "get_object_or_404", "find_one"):
            # The kind is in the call: Order.query.get(id), db.get(Order, id) or
            # db.query(Order).filter(Order.id == id)
            kind = [*name.split("."), *sorted(t.names(node))]
            model = next((k for k in kind if k[:1].isupper() and k != "Depends"), "")
            if not model and not {"find_one", "query"} & set(kind):
                continue
        else:
            continue
        if any(isinstance(n, ast.Name) and n.id in params for v in values for n in ast.walk(v)):
            return node, model, last == "execute"
    return None


def _changes(function: t.Function, call: ast.Call, is_sql: bool) -> bool:
    """Is the record that this call loads then edited or deleted? A view counter doesn't count."""
    if is_sql:
        first = call.args[0] if call.args else call.keywords[0].value
        return not _sql(first).lstrip().lower().startswith("select")
    rows = set()
    for names, value in t.assignments(function):
        if any(node is call for node in ast.walk(value)):
            rows.update(names)
    counted = {id(n.target) for n in t.walk(function) if isinstance(n, ast.AugAssign)}
    for node in t.walk(function):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("delete", "update"):
                if any(n is call or (isinstance(n, ast.Name) and n.id in rows)
                       for n in ast.walk(node)):  # fmt: skip
                    return True
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            if id(node) not in counted and t.dotted(node.value) in rows:
                return True
    return False


def _object_owner(
    path: str, function: t.Function, params: set[str], logged_in: bool, owned: set[str]
) -> Finding | None:
    found = _lookup(function, params)
    if not found:
        return None
    call, model, is_sql = found
    used = set()
    for node in [function.args, *function.body, *function.decorator_list]:
        used |= t.names(node)
    # A login alone is not enough: the user must be part of the lookup or of a comparison.
    checks = [] if is_sql else [call]
    checks += [n for n in t.walk(function) if isinstance(n, ast.Compare | ast.If)]
    if any(_WHO.search(name) for node in checks for name in t.names(node)):
        return None
    if any(re.search(r"(?i)owner|perm|check_|verify|authorize|admin", name) for name in used):
        return None
    if not _PRIVATE.search(model):
        # Without a private-looking name: only behind a login, and only if it is changed or
        # the record has an owner.
        if not logged_in:
            return None
        if not _changes(function, call, is_sql):
            public = any(_PUBLIC.search(n) for node in [call, *checks] for n in t.names(node))
            if model not in owned or public:
                return None
    message = (
        "This loads a record by the number or id in the address, and nothing shows that it "
        "belongs to the person asking. Changing the number may show other people's data."
    )
    guidance = (
        "Add the logged-in user to the lookup, for example "
        "Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404(). If "
        "everyone may see these records, you can ignore this."
    )
    cwe = "CWE-639: Authorization Bypass Through User-Controlled Key"
    owasp = "API1:2023 Broken Object Level Authorization"
    return t.finding(
        "t02.python-object-owner", path, call.lineno, message, guidance, cwe, owasp,
        Label.MANUAL_CHECK,
    )  # fmt: skip


def _dependencies(function: t.Function, route_calls: list[ast.Call]):
    """(parameter, what it depends on) for Depends(x) and the type CurrentUser."""
    for call in route_calls:
        for node in ast.walk(t.keyword(call, "dependencies") or ast.Tuple(elts=[])):
            if isinstance(node, ast.Call) and t.dotted(node).endswith("Depends") and node.args:
                yield "", t.dotted(node.args[0]).split(".")[-1]
    args = function.args
    defaults = [None] * (len(args.args) - len(args.defaults)) + list(args.defaults)
    pairs = [*zip(args.args, defaults, strict=True)]
    pairs += zip(args.kwonlyargs, args.kw_defaults, strict=True)
    for arg, default in pairs:
        for part in (default, arg.annotation):
            for node in ast.walk(part) if part else ():
                if isinstance(node, ast.Name) and node.id == "CurrentUser":
                    yield arg.arg, "current_user"
                elif isinstance(node, ast.Call) and t.dotted(node).endswith("Depends"):
                    if node.args:
                        yield arg.arg, t.dotted(node.args[0]).split(".")[-1]


def _only_login(function: t.Function, route_calls: list, defined: dict) -> bool:
    """Is the one thing this route checks that somebody is logged in?"""
    logins, callers = set(), set(_CALLER)
    for d in function.decorator_list:
        name = t.dotted(d).split(".")[-1]
        if d in route_calls or name in _NO_CHECK:
            continue
        if name not in _LOGIN:
            return False
        logins.add(name)
    for parameter, name in _dependencies(function, route_calls):
        if _LOGIN_DEPENDS.match(name):
            logins.add(name)
            callers.add(parameter)
        elif _AUTH.search(name):
            return False
    if not logins:
        return False
    for node in (n for statement in function.body for n in t.walk(statement)):
        # A body that looks at the visitor at all may well check them, or only show their own.
        if isinstance(node, ast.Name) and (node.id in callers or _ROLE.search(node.id)):
            return False
        if isinstance(node, ast.Attribute) and t.dotted(node) == "request.user":
            return False
        if isinstance(node, ast.Call) and _ROLE.search(t.dotted(node.func).split(".")[-1]):
            return False
        # u.role in a list of users is only shown; in an `if` or comparison it is checked.
        if isinstance(node, ast.If | ast.IfExp | ast.Compare):
            test = node if isinstance(node, ast.Compare) else node.test
            if any(map(_ROLE.search, t.names(test))):
                return False
        if isinstance(node, ast.Constant) and node.value == 403:
            return False
        if isinstance(node, ast.Compare) and any(
            _ROLE.search(t.text_of(n)) for n in ast.walk(node)
        ):
            return False
    # The login check itself may be the repo's own function that also looks at the role.
    for login in logins & set(defined):
        inside = defined[login]
        if any(_ROLE_INSIDE.search(n) for n in t.names(inside)):
            return False
        if any(isinstance(n, ast.Constant) and n.value == 403 for n in ast.walk(inside)):
            return False
    return True


def _everyone(node: ast.Call) -> list[ast.Call] | None:
    """The chain of calls if this asks for every row of a table of people."""
    name = t.dotted(node.func)
    django = re.fullmatch(
        r"(\w+)\.objects(\.(all|values|values_list|filter|exclude|order_by|annotate"
        r"|select_related|prefetch_related))+",
        name,
    )
    flask = re.fullmatch(r"(\w+)\.query(\.\w+)*\.all", name)
    session = re.fullmatch(r"(db\.|db\.session\.|session\.)query(\.\w+)*\.all", name)
    chain = [node]
    while isinstance(chain[-1].func, ast.Attribute) and isinstance(chain[-1].func.value, ast.Call):
        chain.append(chain[-1].func.value)
    if session:  # db.query(User).all(): the table is the argument
        model = t.dotted(chain[-1].args[0]).split(".")[0] if chain[-1].args else ""
    elif django or flask:
        model = (django or flask)[1]
    else:
        return None
    if not _PEOPLE.fullmatch(model):
        return None
    for call in chain:  # filter(is_staff=False) is still everyone; filter(id=x) is not
        if t.dotted(call.func).split(".")[-1] in ("filter", "filter_by", "where"):
            values = [*call.args, *(k.value for k in call.keywords)]
            if not all(isinstance(v, ast.Constant) for v in values):
                return None
    return chain


def _used_in(value: ast.expr) -> list[ast.AST]:
    """The variables and calls that this value is made of. len(rows) is only a number."""
    todo = [value]
    for node in todo:  # the list grows while we read it
        if not (isinstance(node, ast.Call) and t.dotted(node) == "len"):
            todo += ast.iter_child_nodes(node)
    return [node for node in todo if isinstance(node, ast.Name | ast.Call)]


class _Flow:
    """What a function stores and what it sends out, read once for all its queries."""

    def __init__(self, function: t.Function) -> None:
        self.stored = [(names, _used_in(value)) for names, value in t.assignments(function)]
        self.sent = []
        for node in t.walk(function):
            if isinstance(node, ast.Return) and node.value:
                self.sent.append(_used_in(node.value))
            elif isinstance(node, ast.Call):
                if t.dotted(node.func).endswith(("writerow", "writerows")):
                    self.sent += map(_used_in, node.args)

    def sends_out(self, query: ast.Call) -> bool:
        """Does what the query found end up in the answer? A count or a mail loop does not."""
        found: set[str] = set()

        def uses(parts: list[ast.AST]) -> bool:
            return any(n is query or (isinstance(n, ast.Name) and n.id in found) for n in parts)

        for names, parts in self.stored:
            if uses(parts):
                found.update(names)
        return any(map(uses, self.sent))


def _everyones_data(path: str, function: t.Function) -> Finding | None:
    """A page without any check that hands out the details of all users."""
    # In a.filter().count() only the whole chain counts, not the part inside it.
    inner = {
        id(n.func.value)
        for n in t.walk(function)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
    }
    queries = [
        (node, chain)
        for node in t.walk(function)
        if isinstance(node, ast.Call) and id(node) not in inner and (chain := _everyone(node))
    ]
    flow = _Flow(function) if queries else None
    for node, chain in queries[:5]:  # a limit, so that a hostile file stays quick
        # .values("name") or {"name": u.name} picks fields: then one of them must be private.
        picked = [
            a
            for c in chain
            if t.dotted(c.func).endswith(("values", "values_list", "with_entities"))
            for a in c.args
        ]
        built = any(
            isinstance(n, ast.ListComp | ast.GeneratorExp)
            and isinstance(n.elt, ast.Dict | ast.Tuple | ast.List | ast.Attribute | ast.JoinedStr)
            for n in t.walk(function)
        )
        seen = [ast.unparse(a) for a in picked]
        if not picked and built:
            seen = [n.attr for n in t.walk(function) if isinstance(n, ast.Attribute)]
        if (picked or built) and not any(map(_PII.search, seen)):
            continue
        if not flow.sends_out(node):
            continue
        message = (
            "This hands out the details of every user and does not check who is asking, so "
            "anyone who finds the address can download them."
        )
        found = _admin_finding(path, function.lineno, message)
        return replace(found, rule_id="breaksec.t01.python-open-user-data")
    return None


def _no_sign_of_a_check(function: t.Function, route_calls: list) -> bool:
    if any(
        d not in route_calls and t.dotted(d).split(".")[-1] not in _NO_CHECK
        for d in function.decorator_list
    ):
        return False
    if any(_AUTH.search(name) for _, name in _dependencies(function, route_calls)):
        return False
    used = set()
    for node in [function.args, *function.body]:
        used |= t.names(node)
    if any(a.arg == "session" for a in function.args.args):
        used.discard("session")
    # filter(is_staff=False) picks rows; it does not look at who is asking.
    used -= {
        k.arg
        for n in t.walk(function)
        if isinstance(n, ast.Call) and t.dotted(n.func).endswith(("filter", "exclude", "filter_by"))
        for k in n.keywords
    }
    asks = any(
        t.dotted(n) == "request.user" for n in t.walk(function) if isinstance(n, ast.Attribute)
    )
    return not asks and not any(_SIGNS.search(name) for name in used)


def _served(trees: list) -> set[str]:
    """The names of the views that a Django urls.py serves."""
    found = set()
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.Call) and t.dotted(node.func) in ("path", "re_path"):
                if len(node.args) > 1:
                    found.add(t.dotted(node.args[1]).split(".")[-1])
    return found


def check(repo: Repo) -> list[Finding]:
    trees = list(t.trees(repo))
    guarded, prefixes = _guarded(trees)
    findings = _django_views(trees)
    owned = _owned(repo, trees)
    defined = {fn.name: fn for _, _, tree in trees for fn in t.functions(tree)}
    served = _served(trees)
    # Middleware that asks for a login on every page: Django views are not open then.
    all_private = any("LoginRequiredMiddleware" in text for text in repo.files.values())
    for path, _, tree in trees:
        stem = path.rsplit("/", 1)[-1][:-3]
        for function in t.functions(tree):
            routes = t.routes(function)
            params = {a.arg for a in function.args.args if re.search(r"(?i)(id|pk)$", a.arg)}
            if not routes:  # a Django view: def order(request, order_id)
                first = [a.arg for a in function.args.args[:1]]
                # @login_required proves who asks, not that the record is theirs.
                others = {t.dotted(d).split(".")[-1] for d in function.decorator_list}
                others -= _NO_CHECK | {"login_required"}
                if first == ["request"] and params and not others:
                    logged_in = others != {t.dotted(d).split(".")[-1] for d in
                                           function.decorator_list} - _NO_CHECK  # fmt: skip
                    if found := _object_owner(path, function, params, logged_in, owned):
                        findings.append(found)
                elif first == ["request"] and function.name in served and not all_private:
                    if _no_sign_of_a_check(function, []) and "admin" not in function.name:
                        if found := _everyones_data(path, function):
                            findings.append(found)
                continue
            urls = [
                prefixes.get(f"{stem}.py", "")
                + prefixes.get(f"{stem}:router" if r.owner == "router" else r.owner, "")
                + r.url
                for r in routes
            ]
            owners = {r.owner for r in routes} | {f"{stem}.py"}
            if "router" in owners:
                owners = owners - {"router"} | {f"{stem}:router"}
            # before_request on the app covers every blueprint too.
            route_calls = [r.call for r in routes]
            shared = bool(owners & guarded or {"app"} & guarded)
            protected = shared or _checks_caller(function, route_calls)
            is_admin = any("admin" in u.lower() for u in urls)
            if is_admin:
                if re.search(r"(?i)log_?in|log_?out|sign_?in", urls[0]):
                    continue
                if not protected:
                    findings.append(_admin_finding(path, function.lineno, _NO_ADMIN_CHECK))
                elif not shared and _only_login(function, route_calls, defined):
                    findings.append(_admin_finding(path, function.lineno, _LOGIN_ONLY))
                continue
            in_url = {p for r in routes for p in _PARAM.findall(r.url)}
            if in_url & params:
                if found := _object_owner(path, function, in_url, protected, owned):
                    findings.append(found)
            if not shared and _no_sign_of_a_check(function, route_calls):
                if found := _everyones_data(path, function):
                    findings.append(found)
    return findings
