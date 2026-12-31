"""Threats 1 and 2: admin pages without a check, and records that anyone can open by number.

Precision first: any sign of a check keeps BREAK quiet. A check can be in another file (a
blueprint's before_request, a router's dependencies), so this is not a Semgrep rule.
"""

from __future__ import annotations

import ast
import re
from dataclasses import replace

from breaksec.checks.python import _tree as t
from breaksec.checks.python._app import App, parameters_given, read_app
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
    r"|reservation|rental|enrol|prescription|payslip|diary"
)
_ROLE = re.compile(
    r"(?i)admin|role|staff|superuser|perm|owner|check|verify|ensure|allow|authori[sz]|forbid"
    r"|^can_|^HTTP_403"
)
_CALLER = {"current_user", "session", "g", "user"}
# The first part of an address that is for staff, next to the app's own words for its roles.
_STAFF = {"staff", "backoffice", "back-office", "moderation", "moderator", "management"}
_BEFORE = re.compile(r"(?i)^(api|v\d+)?$")  # /api/v1/staff: these parts say nothing
# MongoDB calls that take the wanted record as their first argument.
_MONGO_CHANGES = {"update_one", "delete_one", "replace_one", "find_one_and_update"}
_MONGO_CHANGES |= {"find_one_and_delete", "find_one_and_replace"}
_LOOKUPS = {"get", "get_or_404", "filter", "filter_by", "where", "get_object_or_404", "find_one"}
_LOOKUPS |= _MONGO_CHANGES
# Tables of people, and the details that must not be public.
_PEOPLE = re.compile(r"(User|Customer|Patient|Client|Member|Account|Subscriber)s?")
_PERSON = re.compile(
    r"(?i)(^|\.)(auth_)?(user|customer|member|account|patient|student)(_model|s)?(\.|$)"
)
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


# One inclusion of a router: (file, what it is included in, prefix, replaces the own one, Depends)
_Mount = tuple[str, str, str, bool, bool]


def _checking_depends(app: App, call: ast.Call) -> bool:
    """dependencies=[..] that are not all built on a token that anyone can write"""
    given = t.keyword(call, "dependencies")
    if not given:
        return False
    names = [n for n in ast.walk(given) if isinstance(n, ast.Call) and n.args]
    names = [t.dotted(n.args[0]).split(".")[-1] for n in names]
    forged = [any(app.forged(f) for _, f in app.functions.get(n, [])[:3]) for n in names]
    return not forged or not all(forged)


def _guarded(app: App, trees: list) -> tuple[set[str], dict[str, str], dict[str, list[_Mount]]]:
    """Apps, blueprints and routers that check every request; their own address prefix; and each
    place where one is included."""
    guarded, prefixes, mounts = set(), {}, {}
    for path, _, tree in trees:
        stem = path.rsplit("/", 1)[-1][:-3]
        defined = {f.name: f for f in t.functions(tree)}
        for node in t.everything(tree):
            if isinstance(node, t.Function):
                for d in node.decorator_list:
                    name = t.dotted(d)
                    is_hook = name.endswith(("before_request", "before_app_request", "middleware"))
                    looks = is_hook and any(_AUTH.search(n) for n in t.names(node) | {node.name})
                    if looks and _can_refuse(node) and not app.forged(node):
                        guarded.add(name.split(".")[0])
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                owner = t.dotted(node.targets[0])
                prefix = t.keyword(node.value, "prefix") or t.keyword(node.value, "url_prefix")
                if prefix:
                    prefixes[owner] = t.text_of(prefix)
                if _checking_depends(app, node.value):
                    guarded.add(owner)
            elif isinstance(node, ast.Call):
                name = t.dotted(node.func)
                if name.endswith(("include_router", "register_blueprint")) and node.args:
                    target = t.dotted(node.args[0])
                    # include_router(admin.router, ...): also remember the file's name.
                    keys = {target, target.split(".")[0]}
                    if target.endswith(".router"):
                        keys = {target.split(".")[-2] + ".py"}
                    prefix = t.keyword(node, "prefix") or t.keyword(node, "url_prefix")
                    text = t.text_of(prefix) if prefix else ""
                    replaces = bool(prefix) and name.endswith("register_blueprint")
                    deps = _checking_depends(app, node)
                    mount = (path, name.rpartition(".")[0], text, replaces, deps)
                    for key in keys:
                        key = f"{stem}:router" if key == "router" else key
                        mounts.setdefault(key, []).append(mount)
                elif name.endswith("before_request") and node.args:
                    hook = defined.get(t.dotted(node.args[0]))
                    named = _AUTH.search(t.dotted(node.args[0]))
                    looks = named or (hook and any(_AUTH.search(n) for n in t.names(hook)))
                    if looks and (not hook or _can_refuse(hook) and not app.forged(hook)):
                        guarded.add(name.split(".")[0])
                elif name.endswith("add_middleware") and node.args:
                    if _AUTH.search(t.dotted(node.args[0])):
                        guarded.add(name.split(".")[0])
        if "router" in guarded:
            guarded.remove("router")
            guarded.add(f"{stem}:router")
        if "router" in prefixes:
            prefixes[f"{stem}:router"] = prefixes.pop("router")
    # A router is protected by its inclusions only if no file includes it both with and without a
    # check: the open way is a way in.
    parents = set(guarded)
    for key, found in mounts.items():
        checked = {file for file, parent, *_, deps in found if deps or parent in parents}
        unchecked = {file for file, parent, *_, deps in found if not (deps or parent in parents)}
        if any(deps for *_, deps in found) and not checked & unchecked:
            guarded.add(key)
    return guarded, prefixes, mounts


def _urls(stem: str, route: t.Route, prefixes: dict, mounts: dict) -> list[str]:
    """The address of a route, once for each place where its router is included."""
    owner = f"{stem}:router" if route.owner == "router" else route.owner
    own = prefixes.get(owner, "")
    found = mounts.get(owner, [])[:20] + mounts.get(f"{stem}.py", [])[:20]
    ways = [prefix + ("" if replaces else own) for _, _, prefix, replaces, _ in found]
    return [way + route.url for way in ways or [own]]


def _only_a_forged_token(app: App, function: t.Function, route_calls: list) -> bool:
    """Is all that looks like a check here built on a token that anyone can write?"""
    marks = [d for d in function.decorator_list if d not in route_calls]
    names = [t.dotted(d).split(".")[-1] for d in marks]
    other = [  # another decorator, which we have no reason to doubt
        name
        for name in names
        if name not in _NO_CHECK
        and not any(app.forged(f) for _, f in app.functions.get(name, [])[:3])
    ]
    if other or any(app.check_kind(n) for _, n in app.dependencies(function, route_calls)):
        return False
    return len(names) > len([n for n in names if n in _NO_CHECK]) or app.forged(
        function, route_calls
    )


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


def _admin_finding(path: str, line: int, message: str, label: Label = Label.DETECT_ONLY) -> Finding:
    guidance = (
        "Check on the server that the visitor is logged in AND is an admin, before doing "
        "anything: a decorator such as @admin_required in Flask, Depends(require_admin) in "
        "FastAPI, or @staff_member_required in Django. Hiding the link is not enough."
    )
    cwe = "CWE-862: Missing Authorization"
    owasp = "API5:2023 Broken Function Level Authorization"
    rule = "t01.python-unprotected-admin"
    return t.finding(rule, path, line, message, guidance, cwe, owasp, label)


_NO_ADMIN_CHECK = (
    "This admin page or route does not check who is asking, so anyone who types its address "
    "can use it."
)


_UNCHECKED_SIGN_IN = (
    "This admin page or route reads the sign-in token without checking its signature, so anyone "
    "can write their own token and use it."
)


_LOGIN_ONLY = (
    "This admin page or route only checks that the visitor is logged in, never that they are "
    "an admin, so every signed-up user can use this."
)


def _django_views(trees: list, staff: set[str]) -> list[Finding]:
    """Views that urls.py serves under an address with "admin" in it, or for other staff."""
    wanted: dict[str, str] = {}  # view name -> address
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.Call) and t.dotted(node.func) in ("path", "re_path"):
                url = t.text_of(node.args[0]) if node.args else ""
                view = node.args[1] if len(node.args) > 1 else None
                if isinstance(view, ast.Call) and t.dotted(view).endswith(".as_view"):
                    view = view.func.value
                for_staff = "admin" in url.lower() or _staff_area(url, staff)
                if for_staff and isinstance(view, ast.Name | ast.Attribute):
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
            by_name = "admin" in wanted[node.name].lower()
            if not by_name and not (isinstance(node, t.Function) and _staff_only(node)):
                continue
            message = (
                "This admin view does not check that the visitor is an admin, so anyone who "
                "finds the address (or any signed-up user) can use it."
            )
            label = Label.DETECT_ONLY if by_name else Label.MANUAL_CHECK
            findings.append(_admin_finding(path, node.lineno, message, label))
    return findings


def _imports(tree: ast.Module) -> str:
    modules = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            modules.append(node.module or "")
        elif isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
    return " ".join(modules)


def _links_to_a_person(value: ast.expr | None) -> bool:
    """guest = ForeignKey(settings.AUTH_USER_MODEL), guest_id = Field(foreign_key="user.id")"""
    if not isinstance(value, ast.Call):
        return False
    calls = [n for n in ast.walk(value) if isinstance(n, ast.Call)]
    links = [a for c in calls if t.dotted(c).endswith("ForeignKey") for a in c.args[:1]]
    links += [k for c in calls if (k := t.keyword(c, "foreign_key"))]
    return any(_PERSON.search(t.text_of(link) or t.dotted(link)) for link in links)


def _owned(repo: Repo, trees: list) -> set[str]:
    """Models and SQL tables whose rows belong to a user."""
    owned = set()
    for _, _, tree in trees:
        for node in t.everything(tree):
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.Assign | ast.AnnAssign):
                        targets = getattr(item, "targets", None) or [item.target]
                        named = {t.dotted(x) for x in targets} & _OWNER_FIELD
                        if named or _links_to_a_person(item.value):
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
        elif last in _LOOKUPS:
            # The kind is in the call: Order.query.get(id), db.get(Order, id) or
            # db.query(Order).filter(Order.id == id)
            kind = [*name.split("."), *sorted(t.names(node))]
            model = next((k for k in kind if k[:1].isupper() and k != "Depends"), "")
            if last in _MONGO_CHANGES | {"find_one"}:  # db.loans.find_one(..) or db["loans"]
                table = node.func.value if isinstance(node.func, ast.Attribute) else node
                model = t.last_name(table) or model
            if not model and "query" not in kind:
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
    if t.dotted(call).split(".")[-1] in _MONGO_CHANGES:
        return True
    rows = set()
    for names, value in t.assignments(function):
        if any(node is call for node in ast.walk(value)):
            rows.update(names)
    counted = {id(n.target) for n in t.walk(function) if isinstance(n, ast.AugAssign)}
    for node in t.walk(function):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"delete", "update"} | _MONGO_CHANGES:
                if any(n is call or (isinstance(n, ast.Name) and n.id in rows)
                       for n in ast.walk(node)):  # fmt: skip
                    return True
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            if id(node) not in counted and t.dotted(node.value) in rows:
                return True
    return False


def _whole_chain(function: t.Function, call: ast.Call) -> ast.AST:
    """select(X).where(a).where(b) for its part select(X).where(a): the owner may be in b."""
    longest = call
    for node in t.walk(function):
        if isinstance(node, ast.Call):
            part = node
            while isinstance(part, ast.Call | ast.Attribute):
                if part is longest:
                    longest = node
                    break
                part = part.func if isinstance(part, ast.Call) else part.value
    return longest


def _looks_at_caller(app: App, function: t.Function, call: ast.Call | None) -> bool:
    """Is the visitor part of the lookup, or of a comparison? A login alone is not enough."""
    used = set()
    for node in [function.args, *function.body, *function.decorator_list]:
        used |= t.names(node)
    checks = [_whole_chain(function, call)] if call else []
    checks += [n for n in t.walk(function) if isinstance(n, ast.Compare | ast.If)]
    seen = {name for node in checks for name in t.names(node)}
    if "session" in t.view_arguments(function):  # FastAPI: the database, not the visitor
        seen.discard("session")
    seen |= {t.text_of(n) for node in checks if node is not call for n in ast.walk(node)}
    if call:
        seen |= {t.text_of(k) for d in ast.walk(call) if isinstance(d, ast.Dict) for k in d.keys}
    if any(map(_WHO.search, seen)) or seen & app.callers(function):
        return True
    return any(re.search(r"(?i)owner|perm|check_|verify|authorize|admin", name) for name in used)


def _object_owner(
    app: App,
    path: str, function: t.Function, params: set[str], logged_in: bool, owned: set[str],
    caller: t.Function | None = None, forged: bool = False,
) -> Finding | None:  # fmt: skip
    found = _lookup(function, params)
    if not found:
        return None
    call, model, is_sql = found
    if not forged and _looks_at_caller(app, function, None if is_sql else call):
        return None
    if caller and _looks_at_caller(app, caller, None):
        return None
    if not _PRIVATE.search(model):
        # Without a private-looking name: only behind a login, and only if it is changed or
        # the record has an owner.
        if not logged_in:
            return None
        if not _changes(function, call, is_sql):
            checks = [n for n in t.walk(function) if isinstance(n, ast.Compare | ast.If)]
            public = any(_PUBLIC.search(n) for node in [call, *checks] for n in t.names(node))
            if model not in owned or public:
                return None
    return _owner_finding(path, call.lineno)


def _owner_finding(path: str, line: int) -> Finding:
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
        "t02.python-object-owner", path, line, message, guidance, cwe, owasp,
        Label.MANUAL_CHECK,
    )  # fmt: skip


def _opened_elsewhere(
    app: App, function: t.Function, params: set[str], logged_in: bool, owned: set[str]
) -> Finding | None:
    """The same, for a record that a service function or a Depends(get_order) loads."""
    changes = {r.call.func.attr for r in t.routes(function)} & {"put", "patch", "delete"}
    if not changes and not _changes_rows(function):
        owned = set()  # reading a shared post is normal, so then only private names count
    given = []
    for call, path, helper in app.helpers(function):
        who = {name for value in [*call.args, *(k.value for k in call.keywords)]
               for name in t.names(value)} - {"session"}  # fmt: skip
        if not any(map(_WHO.search, who)) and not who & app.callers(function):
            given.append((path, helper, parameters_given(call, helper, params)))
    for _, name in app.dependencies(function, []):
        for path, helper in app.functions.get(name, [])[:1]:
            if not any(app.check_kind(n) for _, n in app.dependencies(helper, [])):
                given.append((path, helper, params & set(t.view_arguments(helper))))
    seen: set[int] = set()
    for path, helper, inside in given:
        if id(helper) in seen:  # so that a hostile file with many calls stays quick
            continue
        seen.add(id(helper))
        if inside and not t.routes(helper):
            if found := _object_owner(app, path, helper, inside, logged_in, owned, function):
                return found
    return None


def _only_login(app: App, function: t.Function, route_calls: list) -> bool:
    """Is the one thing this route checks that somebody is logged in?"""
    logins, callers = False, set(_CALLER)
    for d in function.decorator_list:
        name = t.dotted(d).split(".")[-1]
        if d in route_calls or name in _NO_CHECK:
            continue
        if app.check_kind(name) != "login":
            return False
        logins = True
    for parameter, name in app.dependencies(function, route_calls):
        kind = app.check_kind(name)
        if kind == "login":
            logins = True
            callers.add(parameter)
        elif kind == "role" or _AUTH.search(name):
            return False
    return logins and not _checks_role(function, callers)


def _checks_role(function: t.Function, callers: set[str]) -> bool:
    # `tutor = db.get(User, tutor_id)`: tutor.role is about the record, not about the visitor.
    records: set[str] = set()
    params = set(t.view_arguments(function)) - callers
    for names, value in t.assignments(function):
        used = {n.id for n in ast.walk(value) if isinstance(n, ast.Name)}
        if t.reads_database(value) and used & params and not used & callers:
            records.update(names)
    for node in (n for statement in function.body for n in t.walk(statement)):
        # A body that looks at the visitor at all may well check them, or only show their own.
        if isinstance(node, ast.Name) and (node.id in callers or _ROLE.search(node.id)):
            return True
        if isinstance(node, ast.Attribute) and t.dotted(node) == "request.user":
            return True
        if isinstance(node, ast.Call) and _ROLE.search(t.dotted(node.func).split(".")[-1]):
            return True
        # u.role in a list of users is only shown; in an `if` or comparison it is checked.
        if isinstance(node, ast.If | ast.IfExp | ast.Compare):
            test = node if isinstance(node, ast.Compare) else node.test
            names = {
                n.attr if isinstance(n, ast.Attribute) else n.id
                for n in ast.walk(test)
                if (isinstance(n, ast.Attribute) and t.dotted(n.value) not in records)
                or isinstance(n, ast.Name)
            }
            if any(map(_ROLE.search, names)):
                return True
        if isinstance(node, ast.Constant) and node.value == 403:
            return True
        if isinstance(node, ast.Compare) and any(
            _ROLE.search(t.text_of(n)) for n in ast.walk(node)
        ):
            return True
    return False


def _changes_rows(function: t.Function) -> bool:
    """Does this change or delete records that are already there?"""
    rows = {n for names, v in t.assignments(function) if t.reads_database(v) for n in names}
    for node in t.walk(function):
        if isinstance(node, ast.Call):
            last = t.dotted(node.func).split(".")[-1]
            if last in {"delete", "delete_many", "update_many"} | _MONGO_CHANGES:
                return True
            if last == "update" and t.reads_database(node):
                return True
            if last == "execute" and node.args:
                if re.match(r"(?i)\s*(update|delete)\b", _sql(node.args[0])):
                    return True
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            if t.dotted(node.value) in rows:
                return True
    return False


def _staff_only(function: t.Function) -> bool:
    """Outside /admin we only speak up if the page changes records and never asks who it is."""
    return _changes_rows(function) and not _checks_role(function, _CALLER)


def _staff_area(url: str, staff: set[str]) -> bool:
    """/desk/clear in an app where a check asks for is_desk_staff, or /staff/clear."""
    parts = [p for p in url.lower().split("/") if not _BEFORE.match(p)]
    return bool(parts) and bool({parts[0], parts[0].removesuffix("s")} & staff)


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


def _no_sign_of_a_check(app: App, function: t.Function, route_calls: list) -> bool:
    if any(
        d not in route_calls and t.dotted(d).split(".")[-1] not in _NO_CHECK
        for d in function.decorator_list
    ):
        return False
    for _, name in app.dependencies(function, route_calls):
        if _AUTH.search(name) or app.check_kind(name):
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


# Dealings between one person and the shop: a list of everybody's is for staff.
_DEALINGS = re.compile(
    r"(?i)order(?!_by)|invoice|payment|booking|reservation|appointment|subscription|transaction"
    r"|prescription|payslip|enrol|rental"
)
_ONE_ROW = re.compile(r"(?i)^(id|pk|_id|uuid|code|slug|token|email|phone|key)$")
_LISTS = re.compile(r"\.(all|filter|filter_by|select_related|order_by|exclude|execute|exec|where)$")


def _listed_model(call: ast.Call) -> str:
    """Whose rows does this ask for? Empty if it picks one row, or the visitor's own."""
    calls = [n for n in ast.walk(call) if isinstance(n, ast.Call)]
    model = t.dotted(call).split(".")[0]
    for part in calls:
        name = t.dotted(part.func).split(".")[-1]
        if name in ("select", "query") and part.args:
            model = t.dotted(part.args[0]).split(".")[0]
        elif name in ("execute", "text") and part.args and (sql := _sql(part.args[0])):
            found = re.match(r"(?is)\s*select\s+\*\s+from\s+(\w{1,60})(?!.{0,2000}\bwhere\b)", sql)
            model = found[1].lower() if found else ""
        fields = {k.arg or "" for k in part.keywords}
        fields |= {n.attr for a in part.args for n in ast.walk(a) if isinstance(n, ast.Attribute)}
        if name in ("filter", "filter_by", "where") and any(map(_ONE_ROW.match, fields)):
            return ""
    return "" if any(map(_WHO.search, t.names(call) - {"session", model})) else model


def _everyones_dealings(path: str, function: t.Function, owned: set[str]) -> Finding | None:
    """A page that shows everybody's orders or bookings to anyone who is logged in."""
    if any(isinstance(n, ast.ListComp | ast.GeneratorExp) for n in t.walk(function)):
        return None  # this picks what it shows, such as only the free times
    queries = [
        n
        for n in t.walk(function)
        if isinstance(n, ast.Call) and _LISTS.search(t.dotted(n.func)) and t.reads_database(n)
    ]
    for query in queries[:5]:  # a limit, so that a hostile file stays quick
        model = _listed_model(query)
        if model in owned and _DEALINGS.search(model) and _Flow(function).sends_out(query):
            message = (
                "This shows the orders or bookings of all people, and only checks that the "
                "visitor is logged in, if anything. It looks like a page for staff."
            )
            return _admin_finding(path, function.lineno, message, Label.MANUAL_CHECK)
    return None


_ONE_RECORD_VIEW = re.compile(
    r"^(Detail|Update|Delete)View$|^Retrieve\w{0,20}APIView$|^(Update|Destroy)APIView$"
    r"|^(ReadOnly)?ModelViewSet$"
)
_OWN_CHECK = {"get_queryset", "get_object", "test_func", "dispatch", "get_permissions"}


def _class_login(node: ast.ClassDef) -> bool | None:
    """Does this class view ask for a login? None if it may check more than that."""
    checks = {t.dotted(b).split(".")[-1] for b in node.bases}
    checks = {b for b in checks if b.endswith("Mixin") and not b.endswith("ModelMixin")}
    for item in node.body:
        if isinstance(item, ast.Assign) and t.dotted(item.targets[0]) == "permission_classes":
            checks |= t.names(item.value) - {"AllowAny", "permissions"}
    if checks - {"LoginRequiredMixin", "IsAuthenticated"} or node.decorator_list:
        return None
    return bool(checks)


def _class_views(path: str, tree: ast.Module, owned: set[str]) -> list[Finding]:
    """Django's ready-made views load a record by the address, whoever owns it."""
    findings = []
    for node in t.everything(tree):
        if not isinstance(node, ast.ClassDef) or _class_login(node) is None:
            continue
        if not any(_ONE_RECORD_VIEW.match(t.dotted(b).split(".")[-1]) for b in node.bases):
            continue
        if any(isinstance(i, t.Function) and i.name in _OWN_CHECK for i in node.body):
            continue
        for item in node.body:
            if isinstance(item, ast.Assign) and t.dotted(item.targets[0]) in ("model", "queryset"):
                model = t.dotted(item.value).split(".")[0]
                public = any(_PUBLIC.search(name) for name in t.names(item.value))
                public = public or "AllowAny" in t.names(node)
                reads = any(t.dotted(b).endswith("DetailView") for b in node.bases)
                private = _PRIVATE.search(model) or (
                    _class_login(node) and model in owned and not reads
                )
                if private and not public:
                    findings.append(_owner_finding(path, item.lineno))
                break
    return findings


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
    app = read_app(tuple(trees))
    guarded, prefixes, mounts = _guarded(app, trees)
    staff = _STAFF | app.role_words()
    findings = _django_views(trees, staff)
    owned = _owned(repo, trees)
    served = _served(trees)
    # Middleware that asks for a login on every page: Django views are not open then.
    all_private = any("LoginRequiredMiddleware" in text for text in repo.files.values())
    for path, _, tree in trees:
        stem = path.rsplit("/", 1)[-1][:-3]
        findings += _class_views(path, tree, owned)
        for function in t.functions(tree):
            routes = t.routes(function)
            params = {a.arg for a in function.args.args if re.search(r"(?i)(id|pk)$", a.arg)}
            if not routes:  # a Django view: def order(request, order_id)
                if t.view_arguments(function)[:1] != ["request"]:
                    continue
                around = app.class_of.get(id(function))
                logged_in = _class_login(around) if around else False
                # @login_required proves who asks, not that the record is theirs.
                checks = {t.dotted(d).split(".")[-1] for d in function.decorator_list} - _NO_CHECK
                if logged_in is None or checks - {"login_required"}:
                    continue
                logged_in = logged_in or bool(checks)
                found = _object_owner(app, path, function, params, logged_in, owned)
                found = found or _opened_elsewhere(app, function, params, logged_in, owned)
                if not found and function.name in served and "admin" not in function.name:
                    if not params and not all_private:
                        if _no_sign_of_a_check(app, function, []):
                            found = _everyones_data(path, function)
                    if not found and not _checks_role(function, _CALLER):
                        found = _everyones_dealings(path, function, owned)
                if found:
                    findings.append(found)
                continue
            urls = [url for r in routes for url in _urls(stem, r, prefixes, mounts)]
            owners = {r.owner for r in routes} | {f"{stem}.py"}
            if "router" in owners:
                owners = owners - {"router"} | {f"{stem}:router"}
            # before_request on the app covers every blueprint too.
            route_calls = [r.call for r in routes]
            shared = bool(owners & guarded or {"app"} & guarded)
            proven = any(
                app.check_kind(name) for _, name in app.dependencies(function, route_calls)
            )
            forged = not shared and _only_a_forged_token(app, function, route_calls)
            protected = shared or proven or not forged and _checks_caller(function, route_calls)
            only_login = not shared and _only_login(app, function, route_calls)
            if any("admin" in u.lower() for u in urls):
                if re.search(r"(?i)log_?in|log_?out|sign_?in", urls[0]):
                    continue
                if not protected:
                    message = _UNCHECKED_SIGN_IN if forged else _NO_ADMIN_CHECK
                    findings.append(_admin_finding(path, function.lineno, message))
                elif only_login:
                    findings.append(_admin_finding(path, function.lineno, _LOGIN_ONLY))
                continue
            weak = only_login or not protected
            if weak and any(_staff_area(u, staff) for u in urls) and _staff_only(function):
                message = _LOGIN_ONLY if only_login else _NO_ADMIN_CHECK
                line = function.lineno
                findings.append(_admin_finding(path, line, message, Label.MANUAL_CHECK))
                continue
            found = None
            in_url = {p for r in routes for p in _PARAM.findall(r.url)}
            if in_url & params and not app.checks_role(function, route_calls):
                found = _object_owner(app, path, function, in_url, protected, owned, forged=forged)
                found = found or _opened_elsewhere(app, function, in_url, protected, owned)
            no_check = forged or _no_sign_of_a_check(app, function, route_calls)
            if not found and not shared and no_check:
                found = _everyones_data(path, function)
            if not found and weak:
                found = _everyones_dealings(path, function, owned)
            if found:
                findings.append(found)
    return list(dict.fromkeys(findings))
