"""Threat 7: a coupon, gift card or reward that can be used more than once.

The code reads a code or a flag, sees that it is unused, and then writes. Two requests at the
same moment both pass the check. Only the database can stop that: a unique rule, a condition
inside the update, or a lock. So each write is judged by what stops a second one.

It is found in four forms:
  1. an update that marks something as used, without requiring that it was unused,
  2. a new "redemption" row, in a table with no unique rule (also a vote),
  3. a reward for a code, with no record of the use at all,
  4. `if (row.opened) return`, and later a write that sets the same column. Then the names matter
     less: the code itself says that this may happen only once.

This is a check in Python and not a Semgrep rule, because the unique rule is in the SQL,
Prisma or Drizzle files. BREAK can't see the real database, so it only gives a hint.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache
from itertools import islice

from breaksec.checks.auth._t01_code import parse
from breaksec.checks.commerce._code import (
    Function,
    Proofs,
    Write,
    functions,
    line_of,
    plain,
    without_comments,
    writes,
)
from breaksec.checks.commerce._t04_t05_helpers import Helpers
from breaksec.models import Finding, Label, Repo

# Tables that hold the codes themselves.
_CODES = re.compile(
    r"coupon|voucher|promo|gift(?:card|code)|referral|invit|discountcode|redeem|reward|trialcode"
)
# Tables that hold one row per use. Names are in plain(): no "_" and no final "s".
_USES = re.compile(
    r"redemption"
    r"|(?:coupon|promo|promocode|voucher|code|giftcard|gift|invite)(?:use|usage|claim)$"
    r"|(?:referral|reward|bonus|gift|offer|trial|daily|welcome|dailyreward|dailybonus|freebie)claim"
    r"|^(?:used|claimed|redeemed)(?:coupon|promo|promocode|code|reward|voucher|gift|offer)"
    r"|^user(?:coupon|promocode|voucher|redeemedcode)$|^(?:referral|dailycheckin|checkin|dailyreward)$"
)
# These too, if the code first looks in the same table: "have you claimed this perk already?"
_CLAIMS = re.compile(r"(?<!insurance)(?<!warranty)(?<!expense)(?<!damage)claim$")
# One row per person, but only if the code looks first, or if we see that the table has no rule.
_ONE_EACH = re.compile(
    r"(?:vote|ballot|reward|bonus|bonuse|raffleentry|giveawayentry|contestentry|spin)$"
)
# In a function that also gives something, a look first is enough for these too.
_MAYBE_ONE_EACH = re.compile(r"(?:credit|grant|signup|unlock|completion|use|usage|code)$")
_VOTES = re.compile(r"(?:up)?votes?(?:count)?|votes?total")
_READ_TABLE = re.compile(
    r"""(?:from\(\s{0,9}["'`]?|collection\(\s{0,9}["'`]|\b(?i:from)\s{1,9}|\bprisma\.)(\w{1,80})
      |\b([A-Z]\w{0,60})\.(?:find|exists|count)""",
    re.VERBOSE,
)
# Columns that record a use of a code. Only counted on a table of codes.
_USED = re.compile(
    r"(?:is|has|times)?(?:used|redeemed|claimed)(?:at|by|byid|byuserid|count|times)?"
    r"|(?:current|total|num)?uses|(?:use|usage|redemption)s?count|redemptions|timesused"
    r"|(?:current)?balance|remaining\w{0,20}|uses(?:left|remaining)"
)
# Columns whose name alone says "this person has had it", on any table.
_HAD_IT = re.compile(
    r"(?:has)?(?:claimed|redeemed|received|used)\w{0,20}(?:bonus|reward|coupon|promo|gift|offer|trial)\w{0,20}"
    r"|\w{0,20}(?:bonus|reward|coupon|promo|gift|offer|trial|spin)\w{0,10}(?:claimed|redeemed|used|received)(?:at)?"
    r"|last(?:daily)?(?:claim|reward|bonus|spin|checkin)\w{0,10}"
)
# A filter on the shop's owner or on the expiry date: housekeeping, not a redemption.
_NOT_A_REDEMPTION = re.compile(r"owner|created_?by|merchant|seller|shop_?id", re.IGNORECASE)
# Names for "this happened". They only count if the code looks at the same column first.
_HAPPENED = re.compile(
    r"taken|claimed|redeemed|collected|voted|granted|rewarded|(?<!pa)(?<!un)(?<!foc)(?<!ca)used"
    r"|^uses$|usecount|usagecount|^referredby|^(?:free)?trial(?:start|used|activ)"
)
_OFF = {"false", "null", "undefined", "0"}
# What a reward adds, and functions that add it.
_BALANCE = re.compile(
    r"(?:ai|api|bonus|reward)?(?:credit|token|coin|point|balance|creditbalance|walletbalance)s?"
)
_REWARD_COLUMN = re.compile(
    r"trialend\w{0,10}|plan|tier|(?:is)?(?:pro|premium)(?:until)?|(?:pro|premium)(?:until|expiresat)"
)
_REWARD_RPC = re.compile(
    r"(?:add|increment|grant|award|give|top_?up)\w{0,20}(?:credit|token|coin|point|balance|bonus|reward"
    r"|gem|chip|xp|premium|month|free)"
)
_LEDGER = re.compile(
    r"(?:credit|point|coin|token|wallet)(?:transaction|ledger|grant|entry|history)"
)
# The function is about codes or one-off rewards: its name, a code it reads, a table it reads.
_ABOUT = re.compile(
    r"redeem|coupon|voucher|promo|gift_?(?:card|code)|referral|referrer|invite|welcome|signup[-_]?bonus|daily|(?:free|start)[-_]?trial|claim",
    re.IGNORECASE,
)
# The database can't be raced: a lock, the strictest transaction, or a "set if not there".
_LOCKED = re.compile(
    r"""(?i:for\s{1,9}update\b)|\.for\(\s?["']update|isolationLevel[^\n]{0,60}(?i:serializable)|pg_advisory
      # Firebase starts a transaction again if somebody else changed the data
      | \brunTransaction\(
      | (?:\.ref\([^()\n]{0,200}\)|\b\w{0,40}[rR]ef)\s{0,99}\.transaction\(
      | \bnx\s{0,9}:\s{0,9}true | ["']NX["'] | \.setnx\( | \bacquireLock\( | \bredlock\b""",
    re.VERBOSE,
)
# The code expects the database to refuse a second row: these are the errors for that.
_EXPECTS_REFUSAL = re.compile(
    r"23505|P2002|\b11000\b|\bduplicate key\b|UniqueConstraint|onConflict"
)
_STAFF_ONLY = re.compile(
    r"(?<![\w$])(?:require|assert|ensure|check|verify|is)\w{0,20}(?:Admin|Staff)\b|\.role\s{0,9}!==?"
)

_SQL_TABLE = re.compile(
    r"\b(?:create\s{1,9}table(?:\s{1,9}if\s{1,9}not\s{1,9}exists)?|alter\s{1,9}table(?:\s{1,9}only)?(?:\s{1,9}if\s{1,9}exists)?)"
    r"\s{1,9}(?:\"?public\"?\.)?\"?(\w{1,80})",
    re.IGNORECASE,
)
_SQL_INDEX = re.compile(
    r"\bunique\s{1,9}index\b[^;]{0,200}?\bon\s{1,9}(?:only\s{1,9})?(?:\"?public\"?\.)?\"?(\w{1,80})",
    re.IGNORECASE,
)
# A unique rule, or a primary key that is not just the row's own id.
_SQL_UNIQUE = re.compile(r"\bunique\b|\bprimary\s{1,9}key\s{0,9}\([^(),]{0,80},", re.IGNORECASE)
_SQL_PRIMARY = re.compile(r"\bprimary\s{1,9}key\b(?!\s{0,9}\()", re.IGNORECASE)
_PRISMA_MODEL = re.compile(r"^\s{0,9}model\s{1,9}(\w{1,80})\s{0,9}\{([^}]{0,5000})\}", re.M)
_PRISMA_UNIQUE = re.compile(
    r"@@unique\b|@@id\b|^\s{0,20}(?!id\b)\w{1,60}\s[^\n]{0,200}@(?:unique|id)\b", re.M
)
_DRIZZLE_TABLE = re.compile(
    r"(?:const\s{1,9}(\w{1,80})\s{0,9}=\s{0,9})?\b(?:pg|mysql|sqlite)Table\(\s{0,99}[\"'`](\w{1,80})"
)
_DRIZZLE_UNIQUE = re.compile(r"\bunique(?:Index)?\s{0,9}\(|\bprimaryKey\(\s{0,99}\{\s{0,99}columns")


def check(repo: Repo) -> list[Finding]:
    tables, helpers = _tables(repo), Helpers(repo)
    findings: dict[tuple[str, int, str], Finding] = {}
    for function in functions(repo):
        for finding in helpers.look(function):  # threats 4 and 5
            findings[finding.path, finding.line, finding.rule_id] = finding
        if re.search(r"(?:^|/)admin/", function.path) or _LOCKED.search(function.text):
            continue
        for write in _unguarded(repo, function, tables):
            line = function.source.line(write.start)
            findings[function.path, line, "t07"] = _finding(function.path, line)
    findings |= {(f.path, f.line, "t07"): f for f in _sql_functions(repo, tables)}
    return list(findings.values())


def _unguarded(repo: Repo, function: Function, tables: dict[str, bool]) -> list[Write]:
    """The writes in this function that a second request at the same moment can repeat."""
    text = function.text
    found = writes(function.source, function.piece.start, function.piece.end)
    bad: list[Write] = []
    guarded = False  # this function records the use in a way that works only once
    for write in found:
        columns = {column.lower().replace("_", ""): value for column, value in write.fields}
        if write.op == "rpc":
            guarded = guarded or bool(
                re.search(r"(?:^|_)(?:redeem|claim|use|consume)", write.table)
            )
        elif write.op == "update" and _requires_old_value(write, columns):
            guarded = True  # .update({ used: true }).eq("used", false)
        elif _marks_used(write, columns) or _checked_before(function, write, found):
            if (
                not guarded
                and not _in_blind_transaction(function, write)
                and not _STAFF_ONLY.search(text)
            ):
                bad.append(write)
            else:
                guarded = True
        elif write.op == "delete":  # a code that is deleted can only be deleted once
            guarded = guarded or bool(_CODES.search(write.table)) or write.table.endswith("code")
        elif write.op in ("insert", "upsert"):
            # A unique rule works if the database shows it. Without its definition, trust code
            # that handles the database's refusal.
            unique = tables.get(write.table, bool(_EXPECTS_REFUSAL.search(text))) or write.once
            is_use = _USES.search(write.table) or (
                not guarded and _is_one_each(function, write, found, tables)
            )
            # An order with a unique Stripe id says nothing about the coupon.
            kinds = (_USES, _CLAIMS, _CODES, _LEDGER, _ONE_EACH)
            about_codes = any(kind.search(write.table) for kind in kinds)
            if unique and about_codes:
                guarded = True
            elif is_use:
                bad.append(write)
    if any(write.op != "update" for write in bad):
        # One mistake, one finding: the row records the use, so drop the counter next to it.
        bad = [write for write in bad if not (write.op == "update" and _only_counts(write))]
    if bad or guarded:
        return bad
    return _rewards_without_record(repo, function, found)


def _looks_first(function: Function, write: Write) -> bool:
    """Does the function read this table before it adds a row?"""
    before = _READ_TABLE.finditer(function.source.code, function.piece.start, write.start)
    return any(plain(read[1] or read[2]) == write.table for read in before)


def _is_one_each(function: Function, write: Write, found: list[Write], tables) -> bool:
    if write.table.endswith(("vote", "ballot")) and write.table in tables:
        return True
    names = [_CLAIMS, _ONE_EACH] + ([_MAYBE_ONE_EACH] if _gives(found) else [])
    return any(n.search(write.table) for n in names) and _looks_first(function, write)


def _gives(found: list[Write], but: Write | None = None) -> bool:
    """Does one of these writes add something to somebody's credits, points or gems?"""
    return any(
        _REWARD_RPC.search(write.table)
        if write.op == "rpc"
        else write.op in ("update", "upsert")
        and any(
            re.search(r"\+|\bincrement\b", value) and not re.search(r"(?i)use|count", column)
            for column, value in write.fields
        )
        for write in found
        if write is not but
    )


@lru_cache(maxsize=100)
def _asked(function: Function) -> dict[str, int]:
    """Each word in the condition of an `if` -> where it stands for the first time."""
    words: dict[str, int] = {}
    code, piece = function.source.code, function.piece
    for condition in re.finditer(r"\bif\s?\(([^;{}]{1,300})", code[piece.start : piece.end]):
        for word in re.findall(r"\w{1,80}", condition[1]):
            words.setdefault(word, piece.start + condition.start())
    return words


def _checked_before(function: Function, write: Write, found: list[Write]) -> bool:
    """`if (crate.openedAt) return`, and then an update of openedAt for that one row."""
    if write.op not in ("update", "upsert") or _NOT_A_REDEMPTION.search(write.condition):
        return False
    for column, value in write.fields:
        name = column.lower().replace("_", "")
        if value in _OFF or value.startswith(("!", '"', "'")) or "-" in value.split("+")[0]:
            continue
        # Any column will do if the function gives something, but not the points themselves.
        flag = re.search(r"(?i)^true$|\bDate\b|\bnow\b|TIMESTAMP", value) and _gives(found)
        if not (flag or _HAPPENED.search(name)):
            continue
        if _asked(function).get(column, write.start) < write.start:
            return True
    return False


def _requires_old_value(write: Write, columns: dict[str, str]) -> bool:
    """Does the filter name a column that the update changes? Then it works only once."""
    named = re.findall(r"\w{1,80}", write.condition.lower().replace("_", ""))
    return not columns.keys().isdisjoint(named)


def _only_counts(write: Write) -> bool:
    return all(re.search(r"(?i)uses|count|redemptions", column) for column, _ in write.fields)


def _marks_used(write: Write, columns: dict[str, str]) -> bool:
    if write.op not in ("update", "upsert"):
        return False
    codes = _CODES.search(write.table) and not _USES.search(write.table)
    one_code = re.search(r"(?<![\w.])(?:id|code)\b", write.condition)
    cleans_up = re.search(r"(?i)expir", write.condition) and not one_code
    if _NOT_A_REDEMPTION.search(write.condition) or cleans_up:
        return False
    for name, value in columns.items():
        if _HAD_IT.fullmatch(name) and value not in _OFF:
            return True
        if not codes:
            continue
        if _USED.fullmatch(name) and value not in _OFF:
            return True
        if re.fullmatch(r"(?:is)?(?:active|valid|available)", name) and value == "false":
            return True
        if name == "status" and re.fullmatch(
            r"(?i)[\"'`](used|redeemed|claimed|accepted)[\"'`]|\w+\.(USED|REDEEMED|CLAIMED|ACCEPTED)",
            value,
        ):
            return True
    return False


def _in_blind_transaction(function: Function, write: Write) -> bool:
    """Inside a transaction, in a function that never reads this table to check it first."""
    source = function.source
    for match in re.finditer(r"\$?transaction\(", function.text):
        opening = function.piece.start + match.end() - 1
        if opening < write.start < source.pairs.get(opening, opening):
            reads = re.compile(rf"(?i)\.{write.table}s?\.find|from\([\"'`]?{write.table}")
            return not reads.search(function.text.replace("_", ""))
    return False


def _rewards_without_record(repo: Repo, function: Function, found: list[Write]) -> list[Write]:
    """A reward for a code, when nothing writes down that it was used."""
    text = function.text
    for write in found:  # votes: song.votes + 1, and nobody writes down who voted
        for column, value in write.fields if write.op == "update" else ():
            if _VOTES.fullmatch(column.lower().replace("_", "")) and re.search(
                r"\+\s{0,9}1\b|\bincrement\b\D{0,9}1\b", value
            ):
                return [write]
    if not found or not (
        _ABOUT.search(function.piece.name)
        or _ABOUT.search(function.path)
        or any(_ABOUT.search(route.url) for route in function.routes)
        or _looks_up_code(text)
    ):
        return []
    rewards = [w for w in found if _is_reward(w) and not w.condition.count("null")]
    if not rewards or _STAFF_ONLY.search(text) or Proofs(repo).has(function):
        return []  # nothing given, or bought, or given by the shop owner
    return rewards[:1]


def _looks_up_code(text: str) -> bool:
    return bool(
        re.search(
            r"""from\(\s{0,9}["'`](?:coupon|voucher|promo|gift|invit|referral|trial_code)\w{0,30}["'`]
              |\.(?:coupon|voucher|promo|giftCard|giftCode|invite|invitation|referralCode|trialCode|promoCode)\w{0,30}\.find
              |\b(?:referral|promo|coupon|invite|voucher|gift)_?[Cc]ode\b""",
            text,
            re.VERBOSE,
        )
    )


def _is_reward(write: Write) -> bool:
    if write.op == "rpc":
        return bool(_REWARD_RPC.search(write.table))
    if write.op == "insert":
        return bool(_LEDGER.search(write.table))
    for column, value in write.fields:
        name = column.lower().replace("_", "")
        if _BALANCE.fullmatch(name) and re.search(r"\+|\bincrement\b", value):
            return True
        if (
            _REWARD_COLUMN.fullmatch(name)
            and value not in _OFF
            and not re.search(r"(?i)free", value)
        ):
            return plain(write.table) in (
                "user",
                "profile",
                "account",
                "subscription",
                "team",
                "workspace",
            )
    return False


def _tables(repo: Repo) -> dict[str, bool]:
    """Every table the repo defines -> does it have a unique rule?"""
    tables: dict[str, bool] = {}

    def add(name: str, unique: bool) -> None:
        tables[plain(name)] = tables.get(plain(name), False) or unique

    for path, text in repo.files.items():
        if path.lower().endswith(".sql"):
            for statement in re.sub(r"--[^\n]*", "", text).split(";"):
                if match := _SQL_TABLE.search(statement):
                    add(match[1], _has_unique_rule(statement[match.end() :]))
                if match := _SQL_INDEX.search(statement):
                    add(match[1], True)
        elif path.lower().endswith(".prisma"):
            for name, body in _PRISMA_MODEL.findall(re.sub(r"//[^\n]*", "", text)):
                add(name, bool(_PRISMA_UNIQUE.search(body)))
        elif "Schema(" in text and "model" in text:
            for name, unique in _mongoose_models(text):
                add(name, unique)
        elif "Table(" in text:
            for part in without_comments(text).split("\nexport "):
                if match := _DRIZZLE_TABLE.search(part):
                    unique = bool(_DRIZZLE_UNIQUE.search(part))
                    for name in (match[1], match[2]):
                        if name:
                            add(name, unique)
    return tables


_MODEL = re.compile(
    r"""\bmodel(?:<[^<>()]{1,80}>)?\(\s{0,99}["'`](\w{1,60})["'`]\s{0,9},\s{0,99}(\w{1,60})"""
)
_IS_UNIQUE = re.compile(r"\bunique\s?:\s?(?:true|\[)")


def _mongoose_models(text: str) -> Iterator[tuple[str, bool]]:
    """mongoose.model("Redemption", redemptionSchema): does the schema have a unique rule?"""
    source = parse(text)
    for model in islice(_MODEL.finditer(source.code), 100):
        schema = re.compile(
            rf"\b{model[2]}\s?(?::[^=\n]{{1,80}})?=\s{{0,9}}new\s[\w.]{{1,40}}(?:<[^()]{{1,80}}>)?(\()"
            rf"|\b{model[2]}\.index(\()"
        )
        openers = [m.start(m.lastindex) for m in islice(schema.finditer(source.code), 20)]
        parts = [source.code[at : source.pairs.get(at, at)] for at in openers]
        yield model[1], any(map(_IS_UNIQUE.search, parts))


def _has_unique_rule(columns: str) -> bool:
    """A unique rule, or a primary key on something else than the row's own id."""
    if _SQL_UNIQUE.search(columns):
        return True
    for column in columns.split(","):
        if _SQL_PRIMARY.search(column):
            words = re.findall(r"\w{1,60}", column)
            if words and words[0].lower() != "id":
                return True
    return False


# Database functions, which apps call with supabase.rpc(...).
_SQL_BODY = re.compile(r"(\$\w{0,30}\$)((?:(?!\1).){0,5000})\1", re.DOTALL)
_SQL_UPDATE = re.compile(
    r"\bupdate\s{1,9}(?:public\.)?(\w{1,80})\s{1,9}set\s([^;]{1,400});", re.IGNORECASE
)
_SQL_INSERT = re.compile(
    r"\binsert\s{1,9}into\s{1,9}(?:public\.)?(\w{1,80})\b([^;]{1,600});", re.IGNORECASE
)


def _sql_functions(repo: Repo, tables: dict[str, bool]) -> list[Finding]:
    """A function that reads "unused", then marks it used, with no lock and no condition."""
    found = []
    for path, text in repo.files.items():
        if not path.lower().endswith(".sql"):
            continue
        code = re.sub(r"--[^\n]*", lambda m: " " * len(m[0]), text)
        for body in _SQL_BODY.finditer(code):
            if _LOCKED.search(body[2]) or not re.search(r"\bselect\b", body[2], re.I):
                continue
            for insert in _SQL_INSERT.finditer(body[2]):
                table = plain(insert[1])
                looks = re.search(rf"(?i)\bfrom\s{{1,9}}(?:public\.)?{insert[1]}\b", body[2])
                once = tables.get(table) or re.search(r"(?i)on\s{1,9}conflict", insert[2])
                used = _USES.search(table) and "claim" not in table
                if not once and (used or (looks and re.search(r"claim|vote|reward|bonus", table))):
                    found.append(_finding(path, line_of(code, body.start(2) + insert.start())))
            for update in _SQL_UPDATE.finditer(body[2]):
                table = plain(update[1])
                sets, _, where = re.sub(r"(?i)\bwhere\b", "where", update[2]).partition("where")
                columns = [c.lower() for c in re.findall(r"(\w{1,60})\s{0,9}=", sets)]
                fields = [(c, "true") for c in columns]
                marks = _marks_used(
                    Write(table, "update", 0, 0, fields), {c.replace("_", ""): v for c, v in fields}
                )
                if marks and not any(c in where.lower() for c in columns):
                    found.append(_finding(path, line_of(code, body.start(2) + update.start())))
    return found


def _finding(path: str, line: int) -> Finding:
    return Finding(
        rule_id="breaksec.t07.redeem-twice",
        path=path,
        line=line,
        message=(
            "This uses a coupon, code or reward, and BREAK sees nothing that stops a second "
            "time. Two requests at the same moment can then both redeem it, even if the code "
            "checks for an earlier use first."
        ),
        guidance=(
            "Let the database refuse the second one. Put the condition in the update and give "
            'the reward only if a row changed: .update({ used: true }).eq("id", id)'
            '.eq("used", false).select(). Or save each use as a row with a unique rule, such '
            "as unique (coupon_id, user_id), and give the reward only if the insert worked. If "
            "your database has such a rule already, you can ignore this: BREAK only sees the "
            "files in the repo."
        ),
        label=Label.MANUAL_CHECK,
        cwe="CWE-837: Improper Enforcement of a Single, Unique Action",
        owasp="API6:2023 Unrestricted Access to Sensitive Business Flows",
    )
