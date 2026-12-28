"""Threat 6: a payment webhook that anyone can fake. Threat 12: uploads without limits."""

from __future__ import annotations

import ast
import re

from breaksec.checks.python import _tree as t
from breaksec.models import Finding, Repo

_SIGNED = re.compile(r"construct_event|verify_header|WebhookSignature|compare_digest|hmac\.new")
_TYPE_CHECK = re.compile(
    r"(?i)allow|extension|content_type|mimetype|endswith|splitext|suffix|magic|imghdr|valid"
    r"|^Image$|filetype"
)
_SIZE_CHECK = re.compile(r"(?i)size|^len$|content_length|max_|valid|limit")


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


def _is_files(node: ast.expr) -> bool:
    return t.dotted(node).endswith(("request.files", "request.FILES"))


def _uploads(function: t.Function) -> dict[str, str]:
    """Variables that hold an uploaded file or its bytes -> "streamlit", "typed" or ""."""
    found: dict[str, str] = {}
    for arg in [*function.args.args, *function.args.kwonlyargs]:
        if arg.annotation and "UploadFile" in t.names(arg.annotation):
            found[arg.arg] = ""
    for targets, value in t.assignments(function):
        source = None
        # A Django form or model (a name with a capital letter) checks the file itself.
        if isinstance(value, ast.Call) and t.dotted(value).split(".")[-1][:1].isupper():
            continue
        for node in ast.walk(value):
            if isinstance(node, ast.Subscript) and _is_files(node.value):
                source = ""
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
        elif parts[-1] in ("write", "copyfileobj", "write_bytes"):
            used = {n.id for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)}
            for variable in sorted(used & set(uploads))[:1]:
                yield node.lineno, uploads[variable]


def _upload(path: str, function: t.Function, helpers: dict, limited: bool) -> list[Finding]:
    stores = sorted(_stores(function, _uploads(function)))
    if not stores:
        return []
    line, source = stores[0]
    used = t.names(function)
    for name in used & set(helpers):  # a check may be in a helper of the same file
        used |= t.names(helpers[name])
    used -= {function.name}
    missing = []
    if source != "typed" and not any(_TYPE_CHECK.search(n) for n in used):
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
    trees = list(t.trees(repo))
    limited = any("MAX_CONTENT_LENGTH" in text for _, text, _ in trees)
    for path, text, tree in trees:
        functions = t.functions(tree)
        helpers = {f.name: f for f in functions}
        # A Streamlit script has no functions: look at the whole file as one.
        if "file_uploader" in text:
            empty = ast.parse("def script(): pass").body[0]
            empty.body = [n for n in tree.body if not isinstance(n, t.Function | ast.ClassDef)]
            functions = [*functions, empty]
        for function in functions:
            if found := _webhook(path, text, function):
                findings.append(found)
            findings += _upload(path, function, helpers, limited)
    return findings
