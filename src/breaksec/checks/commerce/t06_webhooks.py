"""Threat 6: payment webhooks that don't check who sent them.

Stripe tells an app "this order is paid" by calling a public address in the app, the
webhook. Anyone can call that address, so Stripe signs its messages. A handler that doesn't
check the signature believes everybody.

This is a check in Python and not a Semgrep rule, because it needs the file's path and may
have to look for the signature check in another file.
"""

from __future__ import annotations

import re
from functools import lru_cache

from breaksec.checks.commerce._code import (
    code_files_by_name,
    imported_names,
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
# Lemon Squeezy, Razorpay, Paddle and Polar. t06-paid-without-proof.yaml has the same list:
# it stays quiet there, so that one mistake gives one finding.
_PAYMENT_EVENT = re.compile(
    r"""["'`](?:(?:checkout\.session|payment_intent|invoice|charge|customer\.subscription)\.\w
      | stripe-signature | order_created | payment\.captured | transaction\.completed
      | order\.paid)""",
    re.VERBOSE | re.IGNORECASE,
)
_ABOUT_MONEY = re.compile(
    r"stripe|payment|\bpaid\b|checkout|paypal|paddle|lemon|razorpay|polar", re.IGNORECASE
)
_CHECKS_SENDER = re.compile(
    r"""\bconstructEvent(?:Async)?\s{0,9}\(
      | \b(?:timingSafeEqual|createHmac)\s{0,9}\(
      | (?<!jwt)\.verify\s{0,9}\(     # Svix: new Webhook(secret).verify(...)
      | \bevents\.retrieve\s{0,9}\(   # asks Stripe for the event itself
      | \bwebhooks\.unmarshal\s{0,9}\(  # Paddle
      | \bWebhooks\(\s{0,9}\{\s{0,99}webhookSecret\b  # Polar's Webhooks({ webhookSecret, ... })
      # A helper whose name says it: verifyStripeSignature(...), validateEvent(...)
      | \b\w{0,30}(?:verif|valid)\w{0,30}(?:signature|webhook|event|hmac|stripe)\w{0,30}\s{0,9}\(
      # A password that both sides know: header !== process.env.WEBHOOK_SECRET
      | (?:Bearer\ \$\{|[!=]==?\s?)process\.env\.\w{0,40}SECRET""",
    re.VERBOSE | re.IGNORECASE,
)
_READS_BODY = r"(?:await\s{1,9}\w{1,50}\.json\(\)|\bJSON\.parse\(|\breq(?:uest)?\.body\b)"
_READS = re.compile(_READS_BODY)
# constructEvent gives back the event, so nothing else should make one from the message.
_UNCHECKED_EVENT = re.compile(rf"\bevent\s{{0,9}}(?::[\w. ]{{1,50}})?=\s{{0,9}}{_READS_BODY}")

_FORGED = "anyone can send a message here that says an order is paid, and get it for free."
_HOW = (
    "Check Stripe's signature before you use anything in the message: "
    "stripe.webhooks.constructEvent(await request.text(), signature, webhookSecret). It needs "
    "the raw text, so don't call request.json() first. On Deno (Supabase functions) and edge "
    "runtimes, use await stripe.webhooks.constructEventAsync(...). Other providers sign their "
    "messages too."
)


def check(repo: Repo) -> list[Finding]:
    findings = []
    by_name = code_files_by_name(repo)
    for path, text in repo.files.items():
        if not _ROUTE.search(path):
            continue
        code = without_comments(text)
        handler = _HANDLER.search(code)
        if handler and _is_payment_webhook(path, code):
            helpers = [
                repo.files[p] for name in imported_names(code) for p in by_name.get(name, [])
            ]
            finding = _judge(helpers, path, code, line_of(code, handler.start()))
            findings += [finding] if finding else []
    return findings


def _is_payment_webhook(path: str, code: str) -> bool:
    if _PAYMENT_EVENT.search(code):
        return True
    return "webhook" in path.lower() and bool(_ABOUT_MONEY.search(f"{path}\n{code}"))


@lru_cache(maxsize=1_000)  # many webhooks can import the same files
def _checks_sender(text: str) -> bool:
    return bool(_CHECKS_SENDER.search(without_comments(text)))


def _judge(helpers: list[str], path: str, code: str, line: int) -> Finding | None:
    reads_body = _READS.search(code)
    if _CHECKS_SENDER.search(code):
        if "constructEvent" not in code or not _UNCHECKED_EVENT.search(code):
            return None
        return _finding(
            "webhook-check-skippable",
            Label.MANUAL_CHECK,
            path,
            line,
            "This webhook checks the signature, but it can also take the event straight from "
            f"the message. If that can happen on your real site, {_FORGED}",
            "Remove the way around the check, also for a missing secret: then answer with an "
            "error. To test on your own PC, `stripe listen` gives you a secret.",
        )
    helper_checks = any(map(_checks_sender, helpers))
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
