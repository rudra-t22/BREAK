"""Threat 6: something is marked as paid because the browser said so.

Only the payment provider knows whether money arrived. A success page, an API route or a
server action can be opened or called by anyone, so marking an order as paid there is only
safe after asking the provider (or checking its signature).

This is a check in Python and not a Semgrep rule, because the write and the proof are often
in different functions or files. Webhooks are judged by t06_webhooks.py instead.
"""

from __future__ import annotations

import re

from breaksec.checks._seen import as_question
from breaksec.checks.auth._app_kind import app_of
from breaksec.checks.auth._firestore import firestore_rules
from breaksec.checks.auth._policies import Who
from breaksec.checks.commerce._code import (
    Function,
    Proofs,
    Write,
    all_writes,
    called,
    functions,
    in_browser,
    is_entry,
    parameter_names,
    plain,
    reached_from,
    request_names,
    root,
)
from breaksec.checks.commerce.t06_webhooks import is_webhook
from breaksec.doors._js_code import ifs, leaves
from breaksec.models import Finding, Label, Repo

# Columns that say "this one has paid", whatever the table is.
_FLAG = re.compile(
    r"(?:is|has)?(?:paid|pro|premium|subscribed|paidat|lifetimeaccess|prouser|premiumuser)"
)
_PAYMENT_STATUS = re.compile(
    r"""["'`](?:paid|success|successful|succeeded|complete|completed)["'`]""", re.I
)
_PAID = re.compile(r"""["'`]paid["'`]|\.PAID\b""", re.I)
_DONE = re.compile(r"""["'`](?:completed?|confirmed|processing)["'`]""", re.I)
_ACTIVE = re.compile(r"""["'`]active["'`]""", re.I)
_PLAN = re.compile(
    r"""["'`](?:pro|premium|plus|paid|business|enterprise|unlimited|lifetime)["'`]""", re.I
)
_MONEY_TABLE = re.compile(
    r"order|purchase|payment|checkout|subscription|donation|invoice|booking|reservation|ticket"
)
_MEMBERSHIP = re.compile(r"subscription|membership")
_PERSON = re.compile(
    r"^(?:profile|user|account|subscription|team|organization|org|workspace|member)"
)
_BALANCE = re.compile(r"(?:ai|api)?(?:credit|token|coin|balance|creditbalance|walletbalance)s?")
_PAID_RPC = re.compile(
    r"mark\w{0,30}paid|upgrade|activate_?(?:sub|pro|premium|plan)|grant_?(?:pro|premium)|complete_?(?:order|payment|purchase)"
)
_CREDIT_RPC = re.compile(r"(?:add|increment|grant|top_?up)\w{0,20}(?:credit|token|coin|balance)")
# "premium" on a post or "subscribed" on a mailing list has nothing to do with paying.
_CONTENT = re.compile(
    r"^(?:post|product|template|course|article|content|video|lesson|item|listing|feature)"
)
_MAILING = re.compile(r"newsletter|subscriber|push|email|mailing|waitlist|notification")
# Reservations are often free, so "confirmed" means paid only in an app that takes money.
_BOOKING = re.compile(r"booking|reservation|ticket")
_PROVIDERS = re.compile(
    r"stripe|paypal|paddle|lemon-?squeezy|razorpay|polar\.sh|mollie", re.IGNORECASE
)
# A coupon or invite can make something free: that is threat 7's business.
_CODE_TABLE = re.compile(
    r"""["'`.](?:coupon|voucher|promo|gift|invite|invitation|trial_?code|referral)\w{0,20}""", re.I
)
_PATH = r"(?<![\w$.])(?:\w{1,40}[?!]?\.){0,4}"
_PRICE = (
    _PATH + r"(?!\w{0,40}(?i:paid|refund|discount|deposit|tax))"
    r"\w{0,40}(?i:total|amount|price|cost)\w{0,40}\s?"
)
_CREDITS = _PATH + r"\w{0,40}(?i:credit|token|coin|balance)\w{0,40}\s?"
_COST = r"\s?[\w.?!]{1,80}"
# if (order.total > 0) return, if (me.credits < cost) return: who hasn't paid has to go
_NOT_PAID = re.compile(
    rf"{_PRICE}(?:>|!==?)\s?0(?![.\w])|{_CREDITS}<=?{_COST}|{_COST}\s?>=?\s?{_CREDITS}"
)
# if (me.credits >= cost) { ... }: only who has enough. For `total === 0` see Proofs.
_ENOUGH = re.compile(rf"{_CREDITS}>=?{_COST}|{_COST}\s?<=?\s?{_CREDITS}")
_NAMES = re.compile(r"[A-Za-z_$][\w$.?!]*")
# { credits: { decrement: cost } }
_CREDITS_TAKEN = re.compile(r"(?i)(?:credit|token|coin|balance)s?\s?:\s?\{\s{0,9}decrement\b")
# if (taken.count === 0) return: the database took nothing, because there were too few credits
_NONE_TAKEN = re.compile(r"!\s?\w{1,40}\.count\b|\.count\s?(?:===?\s?0|!==?\s?1|<\s?1)\b")
_STILL_ACTIVE = re.compile(r"""\.status\s?[!=]==?\s?["']active["']""")
MAX_BEFORE = 20_000  # characters of a function that are read before each write

_SEEN = (
    "BREAK saw a look at a price, at credits or at a subscription before it, so this may be fine. "
    "Check that the code stops if nothing was paid, and that the amount comes from your own data "
    "about this order, not from the browser."
)

_GUIDANCE = (
    "Mark orders as paid only in a webhook that checks Stripe's signature "
    "(stripe.webhooks.constructEvent, or constructEventAsync on Deno and edge runtimes). On a "
    "success page, first ask Stripe: stripe.checkout.sessions.retrieve(session_id), check that "
    'payment_status is "paid", and use the order id saved in that session, not one from the '
    "address bar."
)


def check(repo: Repo) -> list[Finding]:
    every = list(functions(repo))
    reached = reached_from(repo, every)
    proofs = Proofs(repo)
    takes_money = any(_PROVIDERS.search(text) for text in repo.files.values())
    findings, lines = [], set()
    for function in every:
        if len(findings) >= 500:  # more than BREAK shows; a hostile repo could make millions
            break
        path = function.path
        if re.search(r"(?:^|/)admin/", path):
            continue
        # Providers send a POST. Another method in the same file is not the webhook.
        if is_webhook(function):
            continue
        browser = in_browser(function)
        callers = [function] if browser or is_entry(function) else reached.get(function.key, [])
        if not callers:
            continue  # nobody we know of can start it
        found = all_writes(repo, function)
        names = request_names(function) if found else set()
        ours: list[tuple[Write, Finding]] = []
        for write in found:
            theirs = set(names)
            if len(callers) > 1 or callers[0].key != function.key:
                theirs |= parameter_names(function)
            kind = _gives(write, theirs, takes_money)
            if not kind or (kind != "order" and _CODE_TABLE.search(function.text)):
                continue
            if browser and write.call:  # do the rules stop this visitor, or protect the field?
                rules = firestore_rules(repo, app_of(repo, path)[0])
                if rules.who(write.call) in (Who.ADMIN, Who.RULE):
                    continue
            if not browser and (proofs.has(function) or all(map(proofs.has, callers))):
                continue
            line = function.source.line(write.start)
            if (path, line) not in lines:
                lines.add((path, line))
                ours.append((write, _finding(path, line, browser)))
        active = bool(ours) and not browser and _asks_subscription(repo, function)
        for write, finding in ours:
            asks = active or not browser and _asks_price(function, write, names)
            findings.append(as_question(finding, _SEEN) if asks else finding)
    return findings


def _asks_price(function: Function, write: Write, theirs: set[str]) -> bool:
    """Is there an `if` that can mean: it is free, or paid with credits? It has to stop everybody
    else before this write, or has the write in it. Any other look at a price says nothing.

    This can't tell whether it is right, so it only makes the finding a question.
    """
    source, start = function.source, max(function.piece.start, write.start - MAX_BEFORE)
    for (begin, end), body, at in ifs(source, start, write.start):
        end, holds = min(end, begin + 500), body[0] <= write.start <= body[1]
        if not holds and not leaves(source, body):
            continue
        for asked in (_ENOUGH if holds else _NOT_PAID).finditer(source.bare, begin, end):
            if not theirs & {root(name) for name in _NAMES.findall(asked[0])}:
                return True
        if not holds and _NONE_TAKEN.search(source.bare, begin, end):
            if _CREDITS_TAKEN.search(source.bare, start, at):
                return True
    return False


def _asks_subscription(repo: Repo, function: Function) -> bool:
    """Does it, or a function that it calls, ask Stripe and look for an active subscription?"""
    texts = (one.text for one in (function, *called(repo, function)))
    return any("stripe." in text and bool(_STILL_ACTIVE.search(text)) for text in texts)


def _gives(write: Write, theirs: set[str], takes_money: bool) -> str:
    """What this write hands out: "order" (marked as paid), "plan", "credits" or ""."""
    if write.op == "rpc":
        asked = any(root(value) in theirs for _, value in write.fields)
        if asked and _PAID_RPC.search(write.table):
            return "order"
        return "credits" if asked and _CREDIT_RPC.search(write.table) else ""
    if _PAID.search(write.condition):
        return ""  # only changes what is paid already, such as sending it out
    if _MAILING.search(write.table):
        return ""
    values = " ".join(f"{column} {value}" for column, value in write.fields).lower()
    free = "trial" in values or re.search(r"""["'`]free["'`]""", values)
    for column, value in write.fields:
        name, asked = plain(column), root(value) in theirs
        if _FLAG.fullmatch(column.lower().replace("_", "")):
            if value not in ("false", "null", "undefined", "0") and not _CONTENT.search(
                write.table
            ):
                return "order"
        elif name == "paymentstatu" or name == "paymentstatus":
            if _PAYMENT_STATUS.search(value) or asked:
                return "order"
        elif name in ("statu", "orderstatu", "status", "orderstatus"):
            money = _MONEY_TABLE.search(write.table)
            if _BOOKING.search(write.table) and not takes_money:
                money = None
            if _PAID.search(value) or (money and (_DONE.search(value) or asked)):
                return "order"
            if _MEMBERSHIP.search(write.table) and _ACTIVE.search(value) and not free:
                return "plan"
        elif name in (
            "plan",
            "tier",
            "plantype",
            "subscriptionplan",
            "subscriptiontier",
            "membership",
            "subscriptionstatu",
            "subscriptionstatus",
        ):
            paid_plan = _PLAN.search(value) or (
                name.startswith("subscriptionstat") and _ACTIVE.search(value)
            )
            if not free and (paid_plan or (asked and _PERSON.search(write.table))):
                return "plan"
        elif _BALANCE.fullmatch(name):
            amount = re.search(r"(?:\+|increment\s{0,9}:?)\s{0,9}([\w$.]{0,80})", value)
            if amount and root(amount[1] or "increment") in theirs:
                return "credits"
    return ""


def _finding(path: str, line: int, browser: bool) -> Finding:
    message = (
        "This code runs in the browser and marks something as paid. A visitor can send the same "
        "request without paying."
        if browser
        else "This marks something as paid, but BREAK sees no check with the payment provider "
        "here. Anyone can open a success page or call this code themselves, and so get it for "
        "free."
    )
    return Finding(
        rule_id=f"breaksec.t06.paid-{'set-by-browser' if browser else 'without-proof'}",
        path=path,
        line=line,
        message=message,
        guidance=_GUIDANCE,
        label=Label.DETECT_ONLY,
        cwe="CWE-602: Client-Side Enforcement of Server-Side Security",
        owasp="A08:2025 Software or Data Integrity Failures",
    )
