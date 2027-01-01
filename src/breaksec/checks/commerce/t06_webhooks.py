"""Threat 6: payment webhooks that don't check who sent them.

Stripe tells an app "this order is paid" by calling a public address in the app, the
webhook. Anyone can call that address, so Stripe signs its messages. A handler that doesn't
check the signature believes everybody.

This is a check in Python and not a Semgrep rule, because it needs the file's path and may
have to look for the signature check in another file.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._routes import Route
from breaksec.checks.auth._t01_code import parse
from breaksec.checks.commerce._code import (
    OTHER_METHODS,
    Function,
    Proofs,
    code_files_by_name,
    functions,
    helper_texts,
    imported_names,
    is_entry,
    line_of,
    without_comments,
)
from breaksec.models import Finding, Label, Repo

# Files that answer web requests: App Router, Pages Router and Supabase functions.
_ROUTE = re.compile(r"(?:^|/)(?:route\.\w+$|pages/api/|supabase/functions/)")
_HANDLER = re.compile(
    r"""^[ \t]*(?: export\s+(?:async\s+)?function\s+POST\b
                 | export\s+const\s+POST\b
                 | export\s*\{[^{}]{0,200}\bPOST\b
                 | export\s+default\b
                 | (?:Deno\.)?serve\( )""",
    re.MULTILINE | re.VERBOSE,
)
# What only a payment webhook mentions: Stripe's events and signature header, and events of
# Lemon Squeezy, Razorpay, Paddle, PayPal and Polar.
# event.type === "invoice.paid", case "invoice.paid":
_ASKS_TYPE = re.compile(r"\b(?:\w{0,30}[tT]ype|event|topic)\s?===?\s?|\bcase\s")
_PAYMENT_EVENT = re.compile(
    r"""["'`](?:(?:checkout\.session|payment_intent|invoice|charge|customer\.subscription)\.\w
      | stripe-signature | order_created | payment\.captured | transaction\.completed
      | order\.paid | (?:PAYMENT\.(?:CAPTURE|SALE)|CHECKOUT\.ORDER|BILLING\.SUBSCRIPTION)\.
      | subscription_(?:created|payment_success))""",
    re.VERBOSE | re.IGNORECASE,
)
_ABOUT_MONEY = re.compile(
    r"stripe|payment|\bpaid\b|checkout|paypal|paddle|lemon|razorpay|polar", re.IGNORECASE
)
_CHECKS_SENDER = re.compile(
    r"""\bconstructEvent(?:Async)?\s{0,9}\(
      | \b(?:timingSafeEqual|createHmac)\s{0,9}\(
      | verify-webhook-signature | \bverification_status\b   # asks PayPal
      # Svix: new Webhook(secret).verify(...). Not addressApi.verify(...)
      | (?:\)|\bwh|(?:webhook|hook|svix|crypto|subtle|hmac|signature|receiver|verifier)\w{0,20})
        \.verify\s{0,9}\(
      | \bevents\.retrieve\s{0,9}\(   # asks Stripe for the event itself
      | \bwebhooks\.unmarshal\s{0,9}\(  # Paddle
      | \bsync\.processWebhook\(  # Replit's stripe-replit-sync, which checks the signature
      | \bWebhooks\(\s{0,9}\{\s{0,99}webhookSecret\b  # Polar's Webhooks({ webhookSecret, ... })
      # A helper whose name says it: verifyStripeSignature(...), validateEvent(...)
      | \b\w{0,30}(?:verif|valid)\w{0,30}(?:signature|webhook|event|hmac|stripe)\w{0,30}\s{0,9}\(
      # A password that both sides know: header !== process.env.WEBHOOK_SECRET
      | (?:Bearer\ \$\{|[!=]==?\s?)process\.env\.\w{0,40}SECRET""",
    re.VERBOSE | re.IGNORECASE,
)
_READS_BODY = (
    r"(?:await\s{1,9}(?:c\.req|\w{1,50})\.json\(\)|\bJSON\.parse\(|\breq(?:uest)?\.body\b)"
)
_READS = re.compile(_READS_BODY)
# constructEvent gives back the event, so nothing else should make one from the message.
_UNCHECKED_EVENT = re.compile(rf"\bevent\s{{0,9}}(?::[\w. ]{{1,50}})?=\s{{0,9}}{_READS_BODY}")

# Looks like a check, but proves nothing: a value compared with itself, a comparison whose
# answer is thrown away, or a check whose error is caught and ignored.
_SAME_TWICE = re.compile(
    r"""\btimingSafeEqual\(\s{0,9}([^,\n]{1,80}),\s{0,9}\1\s{0,9}\)
      | (?<![\w.$])([A-Za-z_$][\w$.]{0,60})\s{0,9}[!=]==?\s{0,9}\2(?![\w.$(\[])""",
    re.VERBOSE,
)
_ANSWER_THROWN_AWAY = re.compile(r"^[ \t]*(?:await\s{1,9})?(?:crypto\.)?timingSafeEqual\(", re.M)
_ERROR_IGNORED = re.compile(
    r"\bconstructEvent(?:Async)?\([^{}]{0,400}\}\s{0,99}catch\s{0,9}(?:\([^()]{0,60}\))?\s{0,9}"
    r"\{(?![^{}]{0,300}\b(?:return|throw|status)\b)[^{}]{0,300}\}"
)
# if (signature) { check it } : a message without a signature is not checked at all.
_ONLY_IF_SIGNED = re.compile(
    r"\bif\s{0,9}\(\s{0,9}(?:sig|signature|secret|webhookSecret|process\.env\.\w{0,40}SECRET)"
    r"(?:\s{0,9}&&\s{0,9}[\w.]{1,60}){0,2}\s{0,9}\)\s{0,9}\{[^{}]{0,300}"
    r"(?:constructEvent|timingSafeEqual)[^{}]{0,300}(?:\{[^{}]{0,200}\}[^{}]{0,200})?\}(?!\s{0,9}else)"
)

_FORGED = "anyone can send a message here that says an order is paid, and get it for free."
_HOW = (
    "Check Stripe's signature before you use anything in the message: "
    "stripe.webhooks.constructEvent(await request.text(), signature, webhookSecret). It needs "
    "the raw text, so don't call request.json() first. On Deno (Supabase functions) and edge "
    "runtimes, use await stripe.webhooks.constructEventAsync(...). Other providers sign their "
    "messages too."
)


_HOW_ROUTE = (
    "Check Stripe's signature before you use anything in the message: "
    "stripe.webhooks.constructEvent(rawBody, signature, webhookSecret). It needs the message "
    "exactly as it was sent. In Express, give this route express.raw({ type: "
    '"application/json" }) and put it above app.use(express.json()); then req.body is the raw '
    "message. In Hono, use await c.req.text(). Fastify needs a plugin that keeps the raw body. "
    "Other providers sign their messages too."
)

# The answer of a check, saved under a name: const ok = verifySignature(...)
_SAVED_ANSWER = re.compile(
    r"\b(?:const|let)\s{1,9}(\w{1,60})\s{0,9}=\s{0,9}(?:await\s{1,9})?(?:crypto\.)?"
    r"(?:timingSafeEqual|(?:verify|validate|isValid)\w{0,40}(?:Signature|Webhook|Hmac))\("
)
_DIGEST = re.compile(r"\b(?:const|let)\s{1,9}(\w{1,60})\s{0,9}=[^;\n]{0,200}\bcreateHmac\(")


def _is_hollow(code: str) -> bool:
    """Is there something that looks like a check, but lets every message through?"""
    if _SAME_TWICE.search(code) or _ANSWER_THROWN_AWAY.search(code):
        return True
    for match in list(_SAVED_ANSWER.finditer(code))[:20]:
        name = match[1]  # it has to decide something: if (!ok), ok ? a : b, return ok
        before = rf"(?:!|\bif\s{{0,9}}\(|&&|\|\||\breturn\s)\s{{0,9}}{name}\b"
        decides = rf"{before}|\b{name}\s{{0,9}}(?:\?|[!=]=|&&|\|\|)"
        if not re.search(decides, code):
            return True
    for match in list(_DIGEST.finditer(code))[:20]:
        name = match[1]  # our own signature has to be compared with theirs
        compared = (
            rf"[!=]==?\s{{0,9}}{name}\b|\b{name}\b\s{{0,9}}[!=]="
            rf"|(?:Equal|compare|from)\([^;\n]{{0,100}}\b{name}\b|\breturn\s{{1,9}}{name}\b"
        )
        if not re.search(compared, code):
            return True
    return False


def check(repo: Repo) -> list[Finding]:
    findings = []
    by_name = code_files_by_name(repo)
    # A cap, so that a hostile file with thousands of functions stays fast.
    proofs = Proofs(repo, webhook=True)
    proven = {f.path for f in islice(_webhook_functions(repo), 200) if proofs.has(f)}
    for path, text in repo.files.items():
        if not _ROUTE.search(path):
            continue
        code = without_comments(text)
        handler = _HANDLER.search(code)
        if handler and _is_payment_webhook(path, code):
            helpers = [
                repo.files[p] for name in imported_names(code) for p in by_name.get(name, [])
            ]
            line = line_of(code, handler.start())
            finding = _judge(helpers, path, code, line, path in proven)
            findings += [finding] if finding else []
    # An edge function with Hono has routes in a file that is a route itself: report it once.
    routes = list(_check_routes(repo, proofs))
    with_routes = {f.path for f in routes}
    return [f for f in findings if f.path not in with_routes] + routes


def _check_routes(repo: Repo, proofs: Proofs) -> Iterator[Finding]:
    """The same for a webhook in an Express, Hono, Fastify or TanStack Start app."""
    for function in functions(repo):
        if not (function.routes and is_webhook(function)):
            continue
        hooks = replace(function, routes=_webhook_routes(function))
        # The first way on which nothing before the handler, and nothing it calls, checks.
        route = next(
            (
                route
                for route, helpers in helper_texts(repo, hooks)
                if not _checks_sender(helpers) or _is_hollow(helpers)
            ),
            None,
        )
        if not route:
            continue  # in middleware, or in a function that gets the message
        code = function.text
        line = parse(repo.files[route.path]).line(route.start)
        finding = _judge([], route.path, code, line, proofs.has(function))
        if finding and route.in_start:
            yield finding
        elif finding:
            how = finding.guidance if finding.guidance != _HOW else _HOW_ROUTE
            yield replace(finding, guidance=how)


def is_webhook(function: Function) -> bool:
    """Does the payment provider call this function? Then this check judges it, not t06_paid.py."""
    if function.routes:
        return bool(_webhook_routes(function))
    if function.piece.name in OTHER_METHODS:
        return False
    return is_webhook_file(function.path, function.source.code)


def reads_payment_event(path: str, routes: tuple[Route, ...], file: str, code: str) -> bool:
    """Is this the part of a webhook that reads the provider's message? Then it has no visitor whose
    object it could be, and this check asks who sent the message. `code`: without comments."""
    if not any(_PAYMENT_EVENT.match(code, m.end()) for m in _ASKS_TYPE.finditer(code)):
        return False
    posts = any(route.method in ("POST", "ALL") for route in routes)
    return posts if routes else is_webhook_file(path, file)


def _webhook_routes(function: Function) -> tuple[Route, ...]:
    """Every way for a POST to this function, if one of them is a payment webhook's address.

    The others count too: /open/webhook leads to the same code as /stripe/webhook.
    """
    posts = tuple(route for route in function.routes if route.method in ("POST", "ALL"))
    money = any(_is_payment_webhook(route.url, function.text) for route in posts)
    return posts if money else ()


@lru_cache(maxsize=1_000)  # asked once for every function of a file
def is_webhook_file(path: str, code: str) -> bool:
    """Is this the webhook's own file?"""
    return bool(_ROUTE.search(path) and _is_payment_webhook(path, code))


# function save(order) {...} or const save = async (order) => {...}
_NAMED_FUNCTION = re.compile(
    r"(?:async\s)?function\b|(?:const|let|var)\s\w{1,80}\s?=\s?(?:async\s?)?"
    r"(?:\([^()]{0,300}\)|\w{1,80})\s?=>"
)


def _webhook_functions(repo: Repo) -> Iterator[Function]:
    # A check in GET or PUT says nothing about the POST that the provider sends.
    # And a helper counts only if the POST uses it: `Proofs` follows the calls from here.
    return (
        f
        for f in functions(repo)
        if not f.routes and is_webhook(f) and (is_entry(f) or not _NAMED_FUNCTION.match(f.text))
    )


def _is_payment_webhook(path: str, code: str) -> bool:
    if _PAYMENT_EVENT.search(code):
        return True
    return "webhook" in path.lower() and bool(_ABOUT_MONEY.search(f"{path}\n{code}"))


@lru_cache(maxsize=1_000)  # many webhooks can import the same files
def _checks_sender(text: str) -> bool:
    return bool(_CHECKS_SENDER.search(without_comments(text)))


def _judge(
    helpers: list[str], path: str, code: str, line: int, asks_provider: bool
) -> Finding | None:
    reads_body = _READS.search(code)
    hollow = _is_hollow(code)
    if _CHECKS_SENDER.search(code) and not hollow:
        unchecked = "constructEvent" in code and _UNCHECKED_EVENT.search(code)
        if not (unchecked or _ERROR_IGNORED.search(code) or _ONLY_IF_SIGNED.search(code)):
            return None
        return _finding(
            "webhook-check-skippable",
            Label.MANUAL_CHECK,
            path,
            line,
            "This webhook checks the signature, but it can also carry on when the check fails "
            f"or is left out. If that can happen on your real site, {_FORGED}",
            "Remove the way around the check, also for a missing secret: then answer with an "
            "error. To test on your own PC, `stripe listen` gives you a secret.",
        )
    helper_checks = any(map(_checks_sender, helpers))
    if asks_provider and not hollow:
        return None  # it asks the provider what really happened, and looks at the answer
    if reads_body and not helper_checks:
        message = f"This payment webhook doesn't check who sent the message, so {_FORGED}"
        return _finding("webhook-not-verified", Label.DETECT_ONLY, path, line, message, _HOW)
    if helper_checks and not reads_body:
        return None  # it hands the raw message to a file that checks signatures
    message = (
        "BREAK sees no signature check in this payment webhook. The check may be in code that "
        f"this file calls; BREAK can't tell. Without one, {_FORGED}"
    )
    return _finding("webhook-check-not-found", Label.MANUAL_CHECK, path, line, message, _HOW)


def _finding(slug: str, label: Label, path: str, line: int, message: str, guidance: str) -> Finding:
    return Finding(
        rule_id=f"breaksec.t06.{slug}",
        path=path,
        line=line,
        message=message,
        guidance=guidance,
        label=label,
        cwe="CWE-347: Improper Verification of Cryptographic Signature",
        owasp="A08:2025 Software or Data Integrity Failures",
    )
