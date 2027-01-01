"""Threat 14: a Firebase database or file storage that is open to the internet.

The app talks to Firebase straight from the browser, so the only protection is the rules
file. _t14_firebase_rules.py reads it; this file decides what is worth reporting.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from breaksec.checks.secrets import _t14_firebase_rules as rules
from breaksec.models import Finding, Label, Repo
from breaksec.safety import CODE_SUFFIXES, is_test_code

PUBLIC = "breaksec.t14.firebase-open-to-everyone"
TEST_MODE = "breaksec.t14.firebase-test-mode"
SIGNED_IN = "breaksec.t14.firebase-any-signed-in-user"
NO_RULES = "breaksec.t14.firebase-rules-not-in-repo"
NOT_CHECKED = "breaksec.t14.firebase-rules-not-checked"
OWN_ROLE = "breaksec.t08.firebase-own-role"
UPLOADS = "breaksec.t12.firebase-upload-without-limit"

_KINDS = {
    PUBLIC: ("CWE-862: Missing Authorization", "A01:2025 Broken Access Control"),
    TEST_MODE: ("CWE-862: Missing Authorization", "A01:2025 Broken Access Control"),
    SIGNED_IN: ("CWE-863: Incorrect Authorization", "A01:2025 Broken Access Control"),
    NO_RULES: ("CWE-862: Missing Authorization", "A01:2025 Broken Access Control"),
    NOT_CHECKED: ("CWE-862: Missing Authorization", "A01:2025 Broken Access Control"),
    OWN_ROLE: (
        "CWE-915: Improperly Controlled Modification of Object Attributes",
        "A01:2025 Broken Access Control",
    ),
    UPLOADS: (
        "CWE-770: Allocation of Resources Without Limits or Throttling",
        "A06:2025 Insecure Design",
    ),
}

_DEPLOY = (
    " Then publish the rules (Firebase console, Rules tab, or `firebase deploy`) and test the app."
)
_OWNER_ONLY = {
    "firestore": "Let only the owner in, for example: `match /users/{userId} { allow read, "
    "write: if request.auth != null && request.auth.uid == userId; }`. Delete any broader "
    "rule that also matches, because one `allow` that says yes is enough." + _DEPLOY,
    "storage": "Let only the owner in, and limit uploads, for example: `match /users/{userId}/"
    "{file} { allow read: if request.auth.uid == userId; allow write: if request.auth.uid == "
    "userId && request.resource.size < 5 * 1024 * 1024 && "
    "request.resource.contentType.matches('image/.*'); }`." + _DEPLOY,
    "database": 'Let only the owner in, for example: `"users": {"$uid": {".read": "auth != null '
    '&& auth.uid == $uid", ".write": "auth != null && auth.uid == $uid"}}`. Remove any rule '
    "higher up that says yes, because it wins." + _DEPLOY,
}

# Collections that anyone may usually read, and ones that hold people's data.
_PUBLIC_NAMES = set(
    "posts products categories articles blog blogs blogposts news faqs recipes events listings "
    "menu menus tags reviews public images assets".split()
)
_PERSONAL_NAMES = set(
    "users user profiles profile accounts members customers orders payments invoices "
    "subscriptions messages chats conversations bookings appointments carts emails addresses "
    "private".split()
)
_FORMS = set(
    "contact contacts contactmessages messages feedback inquiries enquiries waitlist "
    "newsletter subscribers".split()
)
_USERS = {"users", "user", "profiles", "profile", "accounts", "members"}
_WRITES = {"write", "create", "update", "delete"}
_PREFIXES = (("databases", "documents"), ("b", "o"))
_NOT_AN_ID = re.compile(r"[^a-z]")

# A role that the app keeps in the user's own document.
_ROLE_IN_RULES = re.compile(r"\.data\.(?:get\(\s*['\"])?(?:role|roles|isAdmin|is_admin)\b")
_ROLE_IN_CODE = re.compile(
    r"\b(?:userData|userDoc|profile|userProfile|currentUser|user)\??\.(?:data\(\)\??\.)?"
    r"(?:role|isAdmin|is_admin)\b"
    r"|\bisAdmin\s{0,5}:|\brole\s{0,5}:\s{0,5}['\"](?:admin|moderator|teacher|owner|manager)['\"]"
)


def _finding(rule_id: str, path: str, line: int, message: str, guidance: str, label: Label):
    cwe, owasp = _KINDS[rule_id]
    return Finding(rule_id, path, line, message, guidance, label, cwe, owasp)


# --- Part 1: the rules files ---------------------------------------------------------


def _place(scope: rules.Scope) -> tuple[str, bool]:
    """The collection (or folder) a rule is about, and if the rule covers everything."""
    segments = scope.segments
    for first, last in _PREFIXES:
        if segments[:1] == (first,) and segments[2:3] == (last,):
            segments = segments[3:]
    names = [s for s in segments if not s.startswith("{")]
    name = _NOT_AN_ID.sub("", names[-1].lower()) if names else ""
    everything = not names and (not segments or any("=**" in s for s in segments))
    return name, everything


def _what(read: bool, write: bool) -> str:
    return "read and change" if read and write else "read" if read else "change"


# request.auth.uid == request.resource.data.userId, with nothing about the document as it is now
_OWN_NEW_DATA = re.compile(
    r"request\.auth\.uid==request\.resource\.data\.\w+|request\.resource\.data\.\w+==request\.auth\.uid"
)
_OLD_DATA = re.compile(r"(?<!request\.)\bresource\.data|get\(|exists\(|auth\.token\.(?!email)")


# These hold more than a public list, whatever the rules for writing say.
_SOUNDS_PRIVATE = re.compile(
    r"private|secret|medical|patient|student|employee|staff|salar|payroll|invite|token|ticket"
    r"|contract|document|application|submission|report|log|transaction|wallet|note|journal"
    r"|receipt|passport|identit|licen[cs]e|signature|backup|export|prescription"
)


# The same for folders with files: a folder "scans" or "ids" holds no pictures for everyone.
_PRIVATE_FILES = re.compile(
    r"kyc|resume|curriculum|scan|xray|taxes|taxform|taxreturn|attachment|statement|payslip"
    r"|health|insurance|record|verif|selfie|upload|^(?:ids?|cvs?|tax|docs?|files?|idcards?)$"
)


Places = set[tuple[str, ...]]


def _who_writes(allows: list[rules.Allow]) -> tuple[Places, Places]:
    """The places that visitors may write, and those for admins only. Judges each rule once."""
    budget, visitors, admins = [rules.BUDGET], set(), set()
    for allow in allows:
        place = allow.scope.segments
        if allow.operations & _WRITES and place not in visitors:
            wildcards = {s[1:-1] for s in place if s.startswith("{")}
            verdict = rules.judge(allow.condition, allow.scope, wildcards, budget)
            only_admins = verdict.level == rules.NEVER or "admin" in verdict.words.lower()
            (admins if only_admins else visitors).add(place)
    return visitors, admins


def _covers(rule: tuple[str, ...], place: tuple[str, ...]) -> bool:
    """Is this rule about the place, something in it, or a whole tree around it?"""
    around = any("=**" in s for s in rule[-1:]) and place[: len(rule) - 1] == rule[:-1]
    return around or rule[: len(place)] == place


def _only_we_write(allow: rules.Allow, visitors: Places, admins: Places) -> bool:
    """Do the rules say that only admins write here? Then it was put there to be read. Without
    any rule, a server can still store something private here."""
    place = allow.scope.segments
    if any(_covers(rule, place) for rule in visitors):
        return False
    named = any(_covers(rule, place) for rule in admins)
    return named and not _SOUNDS_PRIVATE.search(_place(allow.scope)[0])


def _judge_allow(kind: str, allow: rules.Allow, verdict: rules.Verdict, only_we_write: bool):
    """What is wrong with who gets through: (rule id, message, label), or None."""
    read = bool(allow.operations & {"read", "get", "list"})
    write = bool(allow.operations & _WRITES)
    name, everything = _place(allow.scope)
    thing = "files" if kind == "storage" else "data"
    target = f"everything in your {thing}" if everything else f"the {thing} this rule covers"
    level = verdict.level
    if level >= rules.SIGNED_IN and not write and not everything and name in _PUBLIC_NAMES:
        return None  # meant to be seen
    if level >= rules.SIGNED_IN and not write and name and only_we_write and kind != "storage":
        if name not in _PERSONAL_NAMES | _FORMS and level != rules.TEST_MODE:
            return None
    changes = allow.operations & {"update", "write"}
    if level == rules.RULE and changes and not verdict.owner:
        if _OWN_NEW_DATA.search(verdict.words) and not _OLD_DATA.search(verdict.words):
            return (
                SIGNED_IN,
                "This looks at the owner in the data that the visitor sends, not at the owner of "
                "the document as it is now. So every signed-in user can take over a document of "
                "somebody else, by sending their own id. For update, compare with resource.data.",
                Label.DETECT_ONLY,
            )
    if level == rules.EVERYONE and kind != "storage":
        if allow.operations == {"create"} and "hasOnly" in verdict.words:
            return (
                PUBLIC,
                "Anyone on the internet can add entries here, but only with the fields you list. "
                "That can be right for a form or a donation page. Check that nobody can fill in "
                "something your app trusts, and that a flood of entries would do no harm.",
                Label.MANUAL_CHECK,
            )
        personal = name in _PERSONAL_NAMES | _FORMS
        if read and not write and name and not personal:
            return (
                PUBLIC,
                f"Anyone on the internet can read {target}, without signing in. That is fine for "
                "things that everyone may see. Check that nothing private is stored there.",
                Label.MANUAL_CHECK,
            )
    # Pictures in an advert are for everyone, and scans of contracts are not. The rules can't say
    # which of them are in this folder, so without a telling name it is a question.
    if level == rules.EVERYONE and kind == "storage" and read and not write and name:
        private = _SOUNDS_PRIVATE.search(name) or _PRIVATE_FILES.search(name)
        if name not in _PERSONAL_NAMES | _FORMS and not private:
            return (
                PUBLIC,
                f"Anyone on the internet can read {target}, without signing in. That is fine for "
                "pictures that everyone may see. Check that no private files are stored there.",
                Label.MANUAL_CHECK,
            )
    if level == rules.EVERYONE:
        if allow.operations == {"create"} and name in _FORMS:
            return (
                PUBLIC,
                "Anyone on the internet can add entries here, as many and as big as they like. "
                "That is normal for a contact form, so check that this is what it is for.",
                Label.MANUAL_CHECK,
            )
        return (
            PUBLIC,
            f"Anyone on the internet can {_what(read, write)} {target}, without signing in.",
            Label.DETECT_ONLY,
        )
    if level == rules.TEST_MODE:
        return (
            TEST_MODE,
            f"This is Firebase's test mode: until a set date, anyone on the internet can "
            f"{_what(read, write)} {target}. After that date every request is refused and the "
            "app stops working. Moving the date is not a fix.",
            Label.DETECT_ONLY,
        )
    if level == rules.SIGNED_IN:
        sure = write or everything or name in _PERSONAL_NAMES
        return (
            SIGNED_IN,
            f"Every signed-in user can {_what(read, write)} {target}, including what belongs "
            "to other people. Usually anyone can sign up.",
            Label.DETECT_ONLY if sure else Label.MANUAL_CHECK,
        )
    return None


def _check_file(kind: str, path: str, allows: list[rules.Allow], has_roles: bool):
    budget = [rules.BUDGET]
    written = None
    for allow in allows:
        wildcards = {s[1:-1] for s in allow.scope.segments if s.startswith("{")}
        verdict = rules.judge(allow.condition, allow.scope, wildcards, budget)
        if not allow.operations & (_WRITES | {"read", "get", "list"}):
            continue
        reads_only = not allow.operations & _WRITES and verdict.level >= rules.SIGNED_IN
        if reads_only and written is None:
            written = _who_writes(allows)
        only_we_write = reads_only and _only_we_write(allow, *written)
        problem = _judge_allow(kind, allow, verdict, only_we_write)
        if problem:
            rule_id, message, label = problem
            yield _finding(rule_id, path, allow.line, message, _OWNER_ONLY[kind], label)
        adds = allow.operations & {"write", "create", "update"}
        if not adds or verdict.level == rules.NEVER:
            continue
        name, _ = _place(allow.scope)
        if kind == "firestore" and has_roles and name in _USERS:
            if verdict.level == rules.RULE and verdict.owner and not verdict.guard:
                yield _finding(
                    OWN_ROLE,
                    path,
                    allow.line,
                    "Users can change their own document, and your app keeps a role (such as "
                    "admin) in such documents. A user may be able to make themselves admin.",
                    "Forbid changing those fields, for example add to the update rule: "
                    "`&& !request.resource.data.diff(resource.data).affectedKeys()"
                    ".hasAny(['role', 'isAdmin'])`, and on create require the default role."
                    + _DEPLOY,
                    Label.MANUAL_CHECK,
                )
        limited = "resource.size" in verdict.words and "contentType" in verdict.words
        if kind == "storage" and not problem and not limited and "admin" not in verdict.words:
            yield _finding(
                UPLOADS,
                path,
                allow.line,
                "Uploads here are not limited in both size and file type, so someone can fill "
                "your storage (which you pay for) or upload harmful files.",
                _OWNER_ONLY["storage"],
                Label.MANUAL_CHECK,
            )


def _kind(path: str, text: str) -> str:
    """Which Firebase product a file's rules are for. Empty if it is no rules file."""
    name = PurePosixPath(path).name.lower()
    if name.endswith("database.rules.json"):
        return "database"
    if not name.endswith(".rules"):
        return ""
    if "firebase.storage" in text:
        return "storage"
    return "firestore" if "cloud.firestore" in text else ""


def _has_roles(repo: Repo) -> bool:
    return any(
        (path.endswith(".rules") and _ROLE_IN_RULES.search(text))
        or (PurePosixPath(path).suffix in CODE_SUFFIXES and _ROLE_IN_CODE.search(text))
        for path, text in repo.files.items()
    )


# --- Part 2: an app with a Firebase database but no rules file ------------------------

# The browser library's database parts, as a package or from Google's CDN. Not
# firebase-admin (a server's key skips the rules), auth or analytics.
_DATABASE_IMPORT = re.compile(
    r"^(?!\s{0,20}import\s{1,5}type\b)[^\n]{0,300}?"
    r"(?:['\"]@?firebase/(?:compat/)?(?:firestore(?:/lite)?|database|storage)['\"]"
    r"|/firebase-(?:firestore|database|storage)(?:-compat)?\.js"
    r"|['\"]@react-native-firebase/(?:firestore|database|storage)['\"])",
    re.MULTILINE,
)
_START = re.compile(r"\binitializeApp\s{0,5}\(")


def _missing_rules(repo: Repo, seen: set[str]) -> Iterator[Finding]:
    uses = {}
    for path, text in repo.files.items():
        if PurePosixPath(path).suffix.lower() in CODE_SUFFIXES | {".html"}:
            for match in _DATABASE_IMPORT.finditer(text) if "firebase" in text else ():
                product = re.search(
                    r"(firestore|database|storage)\W*(?:lite|compat)?\W*(?:js)?\W*$", match[0]
                )
                if product and product[1] not in seen:
                    uses.setdefault(path, match)
    if not uses:
        return
    # Report the file that starts Firebase; if there is none, one that uses the database.
    starts = (
        (path, match)
        for path, text in sorted(repo.files.items())
        if "firebase" in text and "firebase-admin" not in text
        if PurePosixPath(path).suffix.lower() in CODE_SUFFIXES | {".html"}
        if (match := _START.search(text))
    )
    path, match = next(starts, min(uses.items()))
    yield _finding(
        NO_RULES,
        path,
        repo.files[path].count("\n", 0, match.start()) + 1,
        "Your app uses a Firebase database or file storage, but its security rules are not "
        "in this folder, so BREAK can't see who may read and change your data.",
        "Open the Firebase console, then Firestore Database, Realtime Database or Storage, "
        "then the Rules tab. Make sure no rule says `if true` or `request.time < ...`. Save "
        "a copy as firestore.rules, storage.rules or database.rules.json and scan again.",
        Label.MANUAL_CHECK,
    )


def check(repo: Repo) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    has_roles = None
    for path, text in sorted(repo.files.items()):
        kind = _kind(path, text)
        if not kind:
            continue
        if is_test_code(path):
            continue
        seen.add(kind)
        if has_roles is None:
            has_roles = _has_roles(repo)
        try:
            tokens = rules.tokenize(text)
            allows = rules.json_rules(tokens) if kind == "database" else rules.parse(tokens)
            findings += list(_check_file(kind, path, allows, has_roles))
        except rules.TooComplex:
            findings.append(
                _finding(
                    NOT_CHECKED,
                    path,
                    1,
                    "NOT CHECKED: this rules file is too large or too tangled for BREAK to read.",
                    "Check in the Firebase console who may read and change your data.",
                    Label.MANUAL_CHECK,
                )
            )
    return findings + list(_missing_rules(repo, seen))
