"""What to fix first, in words that need no security knowledge.

The order is fixed: how much harm the mistake does, and how easy it is to use. Problems that
BREAK is sure about come before those that a person has to check.
"""

from __future__ import annotations

from breaksec.models import Finding, Label, ScanResult

# Most urgent first: threat -> (what it means for the app, what can happen)
URGENCY = {
    "t14": (
        "Your database is open to strangers",
        "Anyone with a browser can read or change the data of all your users.",
    ),
    "t03": (
        "A secret key is public",
        "Anyone can copy it and use your account, and you pay the bill.",
    ),
    "t13": (
        "Your file with secret keys is in Git",
        "Everyone who can see the code can use your keys.",
    ),
    "t01": (
        "Strangers can use your admin tools",
        "Nothing on the server or in the database asks whether the visitor is an admin.",
    ),
    "t08": (
        "Users can make themselves an admin",
        "The app believes the role that a visitor sends.",
    ),
    "t02": (
        "Users may see each other's data",
        "Changing a number in the address could open somebody else's order or profile.",
    ),
    "t06": (
        "People can get your product without paying",
        "The app marks an order as paid without asking the payment company.",
    ),
    "t04": (
        "Customers can choose their own price",
        "The app believes the price that the browser sends.",
    ),
    "t11": (
        "A user can attack your other users",
        "Text from one user can run as code in the browsers of others.",
    ),
    "t09": (
        "Login codes can be guessed",
        "Somebody could log in as another person.",
    ),
    "t12": (
        "People can upload anything",
        "Such as a harmful web page, or files that fill your storage.",
    ),
    "t07": (
        "Coupons or rewards can be used twice",
        "Two requests at the same moment can both work.",
    ),
    "t05": (
        "People can order a negative amount",
        "Ordering -5 items makes the total smaller.",
    ),
    "t10": (
        "Users can trick your AI",
        "Their text can change what the AI does.",
    ),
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
