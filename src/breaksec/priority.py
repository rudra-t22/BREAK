"""What to fix first, in words that need no security knowledge.

The order is fixed: how much harm the mistake does, and how easy it is to use. Problems that
BREAK is sure about come before those that a person has to check.
"""

from __future__ import annotations

from breaksec.models import Finding, Label, ScanResult

# Most urgent first. Each phrase completes "Someone can" or "Someone could".
URGENCY = {
    "t14": (
        "Your database is open to people who should not have access",
        "read or change data meant for other users",
    ),
    "t03": ("A secret key is public", "copy the key and use the service under your account"),
    "t13": (
        "Git can expose your secret files",
        "use keys exposed when a secret file is shared through Git",
    ),
    "t01": (
        "Strangers can use your admin tools",
        "open an admin page or run an admin action without permission",
    ),
    "t08": (
        "Users can give themselves extra permissions",
        "give themselves extra privileges by changing their account details",
    ),
    "t02": (
        "Users can see each other's private data",
        "change /orders/41 to /orders/42 and read another customer's order",
    ),
    "t06": ("Unpaid orders can look paid", "make an unpaid order look paid"),
    "t04": (
        "Customers can choose their own price",
        "change the price to one cent before placing an order",
    ),
    "t11": (
        "User input can run as code on your site",
        "make a script run in another visitor's browser",
    ),
    "t09": (
        "People can guess your security codes",
        "guess a code and use it to access someone else's account",
    ),
    "t12": (
        "Your app can accept unsafe uploads",
        "upload harmful files or fill your storage with huge files",
    ),
    "t07": (
        "People can claim the same reward twice",
        "send two requests at once and claim the same reward twice",
    ),
    "t05": (
        "Customers can order a negative quantity",
        "order a negative quantity to lower the total or gain credit",
    ),
    "t10": (
        "Users can trick your AI into taking unsafe actions",
        "trick the AI into following their instructions instead of yours",
    ),
}

# A new rule inherits its threat's phrase unless the consequence is different.
_RULE_ATTACKS = {
    "breaksec.t01.admin-only-signed-in": "use admin tools with an ordinary account",
    "breaksec.t01.admin-data-open": "access admin data directly without opening the admin page",
    "breaksec.t01.admin-policies-not-seen": "access admin data if the database allows it",
    "breaksec.t01.staff-door-open": "use a part of your app that looks meant for staff",
    "breaksec.t01.staff-door-open-without-login": (
        "use a part of your app that looks meant for staff, without a login"
    ),
    "breaksec.t01.contact-details-for-every-account": "see other people's contact details",
    "breaksec.t02.object-open-to-every-account": "read or change other people's things by their id",
    "breaksec.t02.object-open-to-every-account-without-login": (
        "read or change other people's things by their id, without a login"
    ),
    "breaksec.t03.secret-in-response": "copy a key from a server response and use your account",
    "breaksec.t04.price-saved-by-browser": "save a lower price for an item from their browser",
    "breaksec.t06.webhook-not-verified": "send a fake payment message to get a free order",
    "breaksec.t06.paid-set-by-browser": "mark an order as paid from their browser without paying",
    "breaksec.t10.model-output-run-as-code": "trick the AI into returning code that your app runs",
    "breaksec.t10.model-output-as-sql": "get the AI to run an unwanted database query",
    "breaksec.t10.model-output-as-html": "make a script in an AI reply run in a visitor's browser",
    "breaksec.t10.tool-acts-without-asking": "trick the AI into acting without your approval",
    "breaksec.t11.python-template-injection": "make your server run code hidden in a page template",
    "breaksec.t11.user-chosen-url": "make a link run a script when a visitor opens it",
    "breaksec.t12.upload-no-size-limit": "fill your storage by uploading huge files",
    "breaksec.t12.upload-no-type-check": "upload a harmful web page disguised as an image",
    "breaksec.t13.env-file-tracked": "read keys if they have access to the Git repository",
    "breaksec.t13.env-not-ignored": "copy keys if you accidentally commit and share the file",
    "breaksec.t13.gitignore-too-big": "copy keys if a secret file gets committed and shared",
    "breaksec.t14.firebase-any-signed-in-user": "access other users' data with a basic account",
    "breaksec.t14.firebase-test-mode": "access data without permission while test mode is active",
    "breaksec.t14.public-write-policy": "write to the table without permission from its owner",
    "breaksec.t14.rls-only-outside-migrations": "access private data on a fresh installation",
}
_ORDER = list(URGENCY)
# Shown if BREAK found nothing certain. A person can try these in a few minutes.
TRY_YOURSELF = (
    "Log in as a second user. Can you open the first user's pages by copying the address?",
    "Log out and open your admin page.",
    'Go to the "thank you" page of your shop without paying. Is there an order now?',
)


def threat(finding: Finding) -> str:
    return finding.rule_id.split(".")[1]


def attack(finding: Finding) -> str:
    """Explain the consequence without including any text from the scanned app."""
    phrase = _RULE_ATTACKS.get(finding.rule_id)
    if not phrase:
        default = URGENCY.get(threat(finding))
        if not default:
            return "Check the details to see what someone could do."
        phrase = default[1]
    verb = "could" if finding.label is Label.MANUAL_CHECK else "can"
    return f"Someone {verb} {phrase}."


def heading(finding: Finding) -> str:
    """Keep uncertain findings conditional, even in the first line."""
    default = URGENCY.get(threat(finding))
    title = default[0] if default else "Check this finding"
    if finding.label is Label.MANUAL_CHECK:
        return "Please check: " + title.replace(" can ", " could ").replace(" is ", " may be ")
    return title


def most_urgent(findings: list[Finding], number: int = 3) -> list[list[Finding]]:
    """The findings of the most urgent threats, one list per threat."""
    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        groups.setdefault(threat(finding), []).append(finding)

    def urgency(name: str) -> tuple[bool, int]:
        only_maybe = all(f.label is Label.MANUAL_CHECK for f in groups[name])
        return only_maybe, _ORDER.index(name) if name in _ORDER else len(_ORDER)

    chosen = sorted(groups, key=urgency)[:number]
    # In each group, what BREAK is sure about comes first.
    return [sorted(groups[name], key=lambda f: f.label is Label.MANUAL_CHECK) for name in chosen]


def verdict(result: ScanResult) -> str:
    """One sentence that answers "can I ship this?". Never a plain yes."""
    sure = sum(f.label is not Label.MANUAL_CHECK for f in result.findings)
    if sure:
        return f"Don't ship this yet: {sure} problem{'s' if sure > 1 else ''} to fix."
    if result.findings:
        number = len(result.findings)
        return f"Check {number} thing{'s' if number > 1 else ''} before you ship."
    if result.warnings:
        return "BREAK can't tell: it could not check all of this app."
    return "BREAK found none of the mistakes that it knows. That doesn't prove your app is safe."
