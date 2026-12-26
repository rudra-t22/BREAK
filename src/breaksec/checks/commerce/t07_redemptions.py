"""Threat 7: a redemption saved as a new row, with nothing that stops a second one.

`supabase.from("coupon_redemptions").insert({ user_id, coupon_id })` is safe if the database
refuses a second row, so this check looks for a unique rule in the SQL and Prisma files. That
is why it is not a Semgrep rule. A Drizzle schema counts too.
BREAK can't see the real database, so it only gives a hint.
"""

from __future__ import annotations

import re

from breaksec.checks.commerce._code import line_of, without_comments
from breaksec.models import Finding, Label, Repo
from breaksec.safety import CODE_SUFFIXES

_NAME = (
    r"\w{0,40}(?:redemption|(?:coupon|promo|voucher)_?(?:use|usage|claim)"
    r"|(?:referral|reward|bonus|gift|offer)_?claim)\w{0,20}"
)
_INSERT = re.compile(
    rf"""\b\w{{1,50}}\s{{0,99}}\.from\(\s{{0,99}}["'`]({_NAME})["'`]\s{{0,99}}\)\s{{0,99}}\.insert\(
      | \b\w{{1,50}}\.({_NAME})\.create\(
      | \b\w{{1,50}}\.insert\(\s{{0,99}}({_NAME})\s{{0,99}}\)""",
    re.IGNORECASE | re.VERBOSE,
)
# The code expects the database to refuse a second row: these are the errors for that.
_EXPECTS_REFUSAL = re.compile(r"23505|P2002|\bduplicate key\b")
_TRANSACTION = re.compile(r"\btransaction\(")
_UNIQUE = re.compile(
    r"\bunique(?:Index)?\b|\bprimary\s+key\s*\([^(),]*,|@@?unique\b|@@id\b"
    r"|\bprimaryKey\(\s{0,99}\{\s{0,99}columns",
    re.IGNORECASE,
)
_DRIZZLE_TABLE = re.compile(r"\b(?:pg|mysql|sqlite)Table\(")


def check(repo: Repo) -> list[Finding]:
    found = []
    for path, text in repo.files.items():
        if not path.lower().endswith(tuple(CODE_SUFFIXES)):
            continue
        code = without_comments(text)
        if _EXPECTS_REFUSAL.search(code) or _TRANSACTION.search(code):
            continue
        found += [
            (path, line_of(code, m.start()), m[1] or m[2] or m[3]) for m in _INSERT.finditer(code)
        ]
    unique = _tables_with_unique_rule(repo) if found else set()
    return [_finding(path, line) for path, line, table in found if _plain(table) not in unique]


def _plain(name: str) -> str:
    """Prisma's couponRedemption, CouponRedemption and SQL's coupon_redemptions are one name."""
    return name.lower().replace("_", "").removesuffix("s")


def _tables_with_unique_rule(repo: Repo) -> set[str]:
    """Every name in a SQL statement or Prisma model that also has a unique rule."""
    names: set[str] = set()
    for path, text in repo.files.items():
        if path.lower().endswith(".sql"):
            parts = re.sub(r"--[^\n]*", "", text).split(";")
        elif path.lower().endswith(".prisma"):
            parts = re.sub(r"//[^\n]*", "", text).split("\nmodel ")
        elif _DRIZZLE_TABLE.search(text):
            parts = without_comments(text).split("\nexport ")
        else:
            continue
        for part in parts:
            if _UNIQUE.search(part):
                names |= {_plain(word) for word in re.findall(r"\w+", part)}
    return names


def _finding(path: str, line: int) -> Finding:
    return Finding(
        rule_id="breaksec.t07.redemption-not-unique",
        path=path,
        line=line,
        message=(
            "This saves that a coupon or reward was redeemed, and BREAK sees nothing that stops "
            "a second time. Two requests at the same moment can then both redeem it, even if the "
            "code looks for an earlier redemption first."
        ),
        guidance=(
            "Let the database refuse the second one: add a unique rule, such as "
            "unique (coupon_id, user_id), and give the benefit only if the insert worked. If "
            "your database has such a rule already, you can ignore this: BREAK only sees the "
            "SQL and Prisma files in the repo."
        ),
        label=Label.MANUAL_CHECK,
        cwe="CWE-837: Improper Enforcement of a Single, Unique Action",
        owasp="API6:2023 Unrestricted Access to Sensitive Business Flows",
    )
