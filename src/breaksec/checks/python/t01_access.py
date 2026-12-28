"""Threats 1 and 2: admin pages without a check, and records that anyone can open by number.

Precision first: any sign of a check keeps BREAK quiet. A check can be in another file (a
blueprint's before_request, a router's dependencies), so this is not a Semgrep rule.
"""

from __future__ import annotations

import ast
import re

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
_PARAM = re.compile(r"[<{](?:\w{1,20}:)?(\w{0,60}(?:id|pk))(?::\w{1,20})?[>}]", re.IGNORECASE)


def _guarded(trees: list) -> tuple[set[str], dict[str, str]]:
    """Apps, blueprints and routers that check every request; and their address prefix."""
    guarded, prefixes = set(), {}
    for path, _, tree in trees:
        stem = path.rsplit("/", 1)[-1][:-3]
        defined = {f.name: f for f in t.functions(tree)}
        for node in ast.walk(tree):
            if isinstance(node, t.Function):
                for d in node.decorator_list:
                    name = t.dotted(d)
                    is_hook = name.endswith(("before_request", "before_app_request", "middleware"))
                    if is_hook and any(_AUTH.search(n) for n in t.names(node) | {node.name}):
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
                    if _AUTH.search(t.dotted(node.args[0])) or (
                        hook and any(_AUTH.search(n) for n in t.names(hook))
                    ):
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


def _django_views(trees: list) -> list[Finding]:
    """Views that urls.py serves under an address with "admin" in it."""
    wanted: dict[str, str] = {}  # view name -> address
    for _, _, tree in trees:
        for node in ast.walk(tree):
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


def _lookup(function: t.Function, params: set[str]) -> ast.Call | None:
    """The first call that loads a private record by an id from the address."""
    for node in t.walk(function):
        if not isinstance(node, ast.Call):
            continue
        name = t.dotted(node.func)
        last = name.split(".")[-1]
        if last not in (
            "get",
            "get_or_404",
            "filter",
            "filter_by",
            "get_object_or_404",
            "find_one",
        ):
            continue
        values = [*node.args, *(k.value for k in node.keywords)]
        if not any(isinstance(n, ast.Name) and n.id in params for v in values for n in ast.walk(v)):
            continue
        # The record's kind is in the call: Order.query.get(id), db.get(Order, id) or
        # db.query(Order).filter(Order.id == id)
        kind = " ".join([name, *sorted(t.names(node))])
        if re.search(r"(?:^|\.| )[A-Z]\w*|\bfind_one\b|\bquery\b", kind) and _PRIVATE.search(kind):
            return node
    return None


def _object_owner(path: str, function: t.Function, params: set[str]) -> Finding | None:
    call = _lookup(function, params)
    if not call:
        return None
    used = set()
    for node in [function.args, *function.body, *function.decorator_list]:
        used |= t.names(node)
    # A login alone is not enough: the user must be part of the lookup or of a comparison.
    checks = [call, *(n for n in t.walk(function) if isinstance(n, ast.Compare | ast.If))]
    if any(_WHO.search(name) for node in checks for name in t.names(node)):
        return None
    if any(re.search(r"(?i)owner|perm|check_|verify|authorize|admin", name) for name in used):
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


def check(repo: Repo) -> list[Finding]:
    trees = list(t.trees(repo))
    guarded, prefixes = _guarded(trees)
    findings = _django_views(trees)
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
                    if found := _object_owner(path, function, params):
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
            protected = bool(owners & guarded or {"app"} & guarded) or _checks_caller(
                function, [r.call for r in routes]
            )
            is_admin = any("admin" in u.lower() for u in urls)
            if is_admin:
                if not protected and not re.search(r"(?i)log_?in|log_?out|sign_?in", urls[0]):
                    findings.append(_admin_finding(path, function.lineno, _NO_ADMIN_CHECK))
                continue
            in_url = {p for r in routes for p in _PARAM.findall(r.url)}
            if in_url & params and (found := _object_owner(path, function, in_url)):
                findings.append(found)
    return findings
