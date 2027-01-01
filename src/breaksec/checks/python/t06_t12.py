"""Threat 6: a payment webhook that anyone can fake. Threat 12: uploads without limits."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.checks.python._app import App, read_app
from breaksec.models import Finding, Repo

_SIGNED = re.compile(r"construct_event|verify_header|WebhookSignature|compare_digest|hmac\.new")
_TYPE_CHECK = re.compile(
    r"(?i)allow|extension|content_type|mimetype|endswith|splitext|suffix|magic|imghdr|valid"
    r"|^Image$|filetype"
)
_SIZE_CHECK = re.compile(r"(?i)size|^len$|content_length|max_|valid|limit")


# Files without any of these have no webhook, payment or upload, and no check of one.
_WORDS = re.compile(
    r"(?i)webhook|paid|completed|\bfiles\b|FileField|UploadFile|file_uploader|storage"
    r"|MAX_CONTENT_LENGTH|retrieve|construct_event|verify|signature|capture|confirm|succeeded"
    r"|requests\.|httpx|aiohttp"
)


def _webhook(path: str, text: str, function: t.Function) -> Finding | None:
    urls = [r.url for r in t.routes(function)]
    args = [a.arg for a in function.args.args]
    is_webhook = any("webhook" in u.lower() for u in urls) or (
        "webhook" in function.name.lower() and (urls or args[:1] == ["request"])
    )
    code = re.sub(r"#[^\n]*", "", text)  # a comment that mentions the check is no check
    if not is_webhook or "stripe" not in (text + " ".join(urls)).lower() or _SIGNED.search(code):
        return None
    # A helper from another file may check the signature.
    if any(
        re.search(r"(?i)verify|signature", name) for name in t.names(function) - {function.name}
    ):
        return None
    message = (
        "This payment webhook does not check that the message really comes from Stripe. Anyone "
        'can send a fake "payment succeeded" and get your product for free.'
    )
    guidance = (
        "Build the event with stripe.Webhook.construct_event(payload, signature_header, "
        "webhook_secret), using the raw request body and the Stripe-Signature header, and stop "
        "if it raises an error."
    )
    return t.finding(
        "t06.python-unsigned-webhook", path, function.lineno, message, guidance,
        "CWE-347: Improper Verification of Cryptographic Signature",
        "A08:2025 Software or Data Integrity Failures",
    )  # fmt: skip


_PROVIDER = re.compile(
    r"(?i)stripe|razorpay|paypal|mollie|adyen|braintree|paystack|flutterwave|lemon_?squeezy"
    r"|payment_?(api|key|url|ref|intent|secret|provider|gateway)|checkout_url"
)
_ORDER = re.compile(r"(?i)order|booking|invoice|purchase|payment|subscription|reservation|ticket")
# A call that asks the payment provider, or charges the card on the server.
_PROOF = re.compile(
    r"(?i)retrieve|construct_event|verify|signature|capture|confirm|succeeded|charge\.create"
    r"|\.list$|\.search$|^(requests|httpx|aiohttp|client|http|session)\.(get|request)$"
)


_UPDATES = re.compile(r"\.(update|update_one|find_one_and_update)$")
_SQL_PAID = re.compile(
    r"(?is)\s*update\s+(\w{1,60})\s+set\s(?:(?!\bwhere\b).){0,300}?"
    r"(?:\b(?:is_)?paid\s*=\s*(?:1|true)|status\s*=\s*'(?:paid|completed)')"
)


def _says_paid(field: str, value: ast.expr) -> bool:
    if field in ("paid", "is_paid"):
        return isinstance(value, ast.Constant) and value.value is True
    word = t.text_of(value) or t.dotted(value).split(".")[-1]
    return field in ("status", "payment_status", "state") and word.lower() in ("paid", "completed")


def _marks_paid(function: t.Function):
    """Lines where an order is stored as paid."""
    for node in t.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and _ORDER.search(t.dotted(target.value)):
                    if _says_paid(target.attr, node.value):
                        yield node.lineno
        elif isinstance(node, ast.Call) and t.dotted(node.func).endswith("execute") and node.args:
            sql = node.args[0].args[:1] if isinstance(node.args[0], ast.Call) else node.args[:1]
            if sql and (found := _SQL_PAID.match(t.text_of(sql[0]))) and _ORDER.search(found[1]):
                yield node.lineno
        elif isinstance(node, ast.Call) and _UPDATES.search(t.dotted(node.func)):
            # The table is a name (Order, db.orders) or a text (db.table("orders")).
            words = [t.text_of(n) for n in ast.walk(node.func)]
            if not _ORDER.search(" ".join([*t.names(node), *words])):
                continue
            pairs = [(k.arg, k.value) for k in node.keywords]
            for value in (n for a in node.args for n in ast.walk(a)):  # also {"$set": {..}}
                if isinstance(value, ast.Dict):
                    pairs += zip(map(t.text_of, value.keys), value.values, strict=True)
            if any(_says_paid(field, value) for field, value in pairs if field):
                yield node.lineno


def _unproven_payment(path: str, function: t.Function, app: App) -> list[Finding]:
    words = [function.name, *(r.url for r in t.routes(function))]
    words += [t.dotted(d) for d in function.decorator_list]
    words += t.names(function.args)
    # A webhook has its own check, and an admin may mark a cash order as paid.
    if not t.is_view(function) or re.search(r"(?i)webhook|admin|staff|superuser", " ".join(words)):
        return []
    lines = sorted(_marks_paid(function))
    used = t.names(function)
    bodies = [function, *{id(h): h for _, _, h in app.helpers(function)}.values()]
    calls = [t.dotted(n.func) for b in bodies for n in t.walk(b) if isinstance(n, ast.Call)]
    if not lines or any(map(_PROOF.search, calls)):
        return []
    if any(re.search(r"(?i)is_admin|is_staff|superuser|payment_status", n) for n in used):
        return []
    message = (
        "This marks an order as paid without asking the payment provider. Anyone can open this "
        "address themselves and get the goods without paying."
    )
    guidance = (
        "Mark it as paid in the provider's signed webhook, or first ask the provider, for "
        "example stripe.PaymentIntent.retrieve(order.payment_intent).status == 'succeeded'."
    )
    return [
        t.finding(
            "t06.python-paid-without-proof", path, lines[0], message, guidance,
            "CWE-345: Insufficient Verification of Data Authenticity",
            "A06:2025 Insecure Design",
        )
    ]  # fmt: skip


def _unchecked_forms(trees: list) -> set[str]:
    """Django forms with a FileField that nothing checks."""
    found = set()
    for _, _, tree in trees:
        for node in t.everything(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            if any(isinstance(i, t.Function) and i.name.startswith("clean") for i in node.body):
                continue
            for item in node.body:
                value = getattr(item, "value", None)
                if isinstance(value, ast.Call) and t.dotted(value).endswith("forms.FileField"):
                    if not t.keyword(value, "validators"):
                        found.add(node.name)
    return found


def _is_files(node: ast.expr) -> bool:
    return t.dotted(node).endswith(("request.files", "request.FILES"))


def _uploads(function: t.Function, forms: set[str]) -> dict[str, str]:
    """Variables that hold an uploaded file or its bytes -> "streamlit", "typed", "form" or ""."""
    found: dict[str, str] = {}
    filled: set[str] = set()  # variables that hold an unchecked form
    for arg in [*function.args.args, *function.args.kwonlyargs]:
        if arg.annotation and "UploadFile" in t.names(arg.annotation):
            found[arg.arg] = ""
    for targets, value in t.assignments(function):
        source = None
        if isinstance(value, ast.Call) and t.dotted(value).split(".")[-1] in forms:
            filled.update(targets)
        # A Django form or model (a name with a capital letter) checks the file itself.
        if isinstance(value, ast.Call) and t.dotted(value).split(".")[-1][:1].isupper():
            continue
        for node in ast.walk(value):
            if isinstance(node, ast.Subscript) and _is_files(node.value):
                source = ""
            elif isinstance(node, ast.Subscript) and t.dotted(node.value).endswith("cleaned_data"):
                if t.dotted(node.value).split(".")[0] in filled:
                    source = "form"
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and (node.func.attr in ("get", "getlist") and _is_files(node.func.value))
            ):
                source = ""
            elif isinstance(node, ast.Call) and t.dotted(node.func).endswith("file_uploader"):
                source = "typed" if t.keyword(node, "type") else "streamlit"
            elif isinstance(node, ast.Name) and node.id in found:
                source = found[node.id]
        if source is not None:
            found.update(dict.fromkeys(targets, source))
    return found


def _stores(function: t.Function, uploads: dict[str, str]):
    """(line, upload) for each call that writes an upload to the disk."""
    for node in t.walk(function):
        if not isinstance(node, ast.Call):
            continue
        name = t.dotted(node.func)
        parts = name.split(".")
        if parts[-1] == "save" and (parts[0] in uploads or "request.files" in name.lower()):
            yield node.lineno, uploads.get(parts[0], "")
        elif parts[-1] in ("write", "copyfileobj", "write_bytes") or (
            parts[-1] == "save" and "storage" in name.lower()
        ):
            used = {n.id for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)}
            for variable in sorted(used & set(uploads))[:1]:
                yield node.lineno, uploads[variable]


def _is_bytes(node: ast.AST, tree: ast.Module) -> bool:
    """b"%PDF-", a tuple of those, or a name that this file gives to one."""
    if isinstance(node, ast.Name):
        given = [
            item.value
            for item in tree.body
            if isinstance(item, ast.Assign) and node.id in map(t.dotted, item.targets)
        ]
        return len(given) == 1 and not isinstance(given[0], ast.Name) and _is_bytes(given[0], tree)
    if isinstance(node, ast.Tuple | ast.List | ast.Set):
        return bool(node.elts) and all(_is_bytes(item, tree) for item in node.elts)
    return isinstance(node, ast.Constant) and isinstance(node.value, bytes) and len(node.value) > 1


def _looks_inside(test: ast.expr, wrong: bool, data: set[str], helpers: dict, tree) -> bool:
    """Does this test look at how the data starts? `wrong`: it is true for a wrong file.

    not data.startswith(b"%PDF-"), head != PNG, not is_pdf(data)
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _looks_inside(test.operand, not wrong, data, helpers, tree)
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and wrong:
        return any(_looks_inside(v, wrong, data, helpers, tree) for v in test.values)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        operators = ast.NotEq | ast.NotIn if wrong else ast.Eq | ast.In
        return (
            isinstance(test.ops[0], operators)
            and bool(t.names(test.left) & data)
            and _is_bytes(test.comparators[0], tree)
        )
    if wrong or not isinstance(test, ast.Call):
        return False
    if isinstance(test.func, ast.Attribute):
        started = test.func.attr == "startswith" and t.names(test.func.value) & data
        return bool(started and test.args) and _is_bytes(test.args[0], tree)
    helper = helpers.get(t.dotted(test.func))
    if not helper or not any(t.names(arg) & data for arg in test.args):
        return False
    answers = [n.value for n in t.walk(helper) if isinstance(n, ast.Return) and n.value]
    given = {arg.arg for arg in helper.args.args}
    return bool(answers) and all(_looks_inside(a, False, given, {}, tree) for a in answers)


def _leaves(body: list[ast.stmt]) -> bool:
    """raise, return, or Flask's abort(415)"""
    last = body[-1]
    called = isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
    return isinstance(last, ast.Raise | ast.Return) or (
        called and t.dotted(last.value.func).split(".")[-1] == "abort"
    )


def _checks_content(function: t.Function, data: set[str], helpers: dict, tree, line: int) -> bool:
    """Is a file of another type refused before it is stored at this line?"""
    return any(
        isinstance(item, ast.If)
        and item.lineno < line
        and _leaves(item.body)
        and _looks_inside(item.test, True, data, helpers, tree)
        for item in function.body
    )


def _upload(
    path: str, function: t.Function, helpers: dict, limited: bool, forms: set[str], tree: ast.Module
) -> list[Finding]:
    uploads = _uploads(function, forms)
    stores = sorted(_stores(function, uploads))
    if not stores:
        return []
    line, source = stores[0]
    used = t.names(function)
    for name in used & set(helpers):  # a check may be in a helper of the same file
        used |= t.names(helpers[name])
    used -= {function.name, "unsafe_allow_html"}  # st.markdown's setting checks no file
    if source == "form":  # is_valid() of a form without validators checks nothing
        used -= {"is_valid", "cleaned_data"}
    missing = []
    typed = source == "typed" or any(_TYPE_CHECK.search(n) for n in used)
    if not typed and not _checks_content(function, set(uploads), helpers, tree, line):
        missing.append("a check of the file type")
    # Streamlit stops uploads at 200 MB by itself.
    if not source and not limited and not any(_SIZE_CHECK.search(n) for n in used):
        missing.append("a size limit")
    if not missing:
        return []
    message = (
        f"An uploaded file is stored without {' or '.join(missing)}. Someone can upload a "
        "harmful file, or huge files until your server is full."
    )
    guidance = (
        "Allow only the file endings you need (check the lower-cased ending against a list), "
        "pick the file name yourself, and set a size limit: in Flask "
        'app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024, elsewhere read at most that much '
        "and refuse bigger files."
    )
    return [
        t.finding(
            "t12.python-unrestricted-upload", path, line, message, guidance,
            "CWE-434: Unrestricted Upload of File with Dangerous Type", "A06:2025 Insecure Design",
        )
    ]  # fmt: skip


def check(repo: Repo) -> list[Finding]:
    findings = []
    trees = list(t.trees(repo, _WORDS))
    limited = any("MAX_CONTENT_LENGTH" in text for _, text, _ in trees)
    forms = _unchecked_forms(trees)
    app = read_app(tuple(trees))
    shop = any(_PROVIDER.search(text) for text in repo.files.values())
    for path, text, tree in trees:
        functions = t.functions(tree)
        helpers = {f.name: f for f in functions}
        # A Streamlit script has no functions: look at the whole file as one.
        if "file_uploader" in text:
            functions = [*functions, t.script(tree)]
        for function in functions:
            if found := _webhook(path, text, function):
                findings.append(found)
            findings += _upload(path, function, helpers, limited, forms, tree)
            if shop:
                findings += _unproven_payment(path, function, app)
    return findings
