"""Threat 5: a quantity from a list that was looked at before is a question.

The Semgrep rule follows one value and often loses a check of a whole list, because the check
gives the item another name than the calculation:

    if (items.some((i) => i.quantity < 1)) return ...
    const total = items.reduce((sum, item) => sum + price(item) * item.quantity, 0);

This check looks for such a test of a list. What the rule reports after it, in the same function,
becomes "please check" (see _harmless.py). It doesn't try to prove that the test protects every
item: the loop can stop early, the list can change, or the answer can be the wrong way around.
"""

from __future__ import annotations

import re
from itertools import islice

from breaksec.checks._harmless import seen
from breaksec.checks.auth._t01_code import is_code, parse
from breaksec.models import Finding, Repo

MAX_TESTS = 200  # in one file

SEEN = (
    "BREAK saw that this function compares the items of a list with a lowest value before this "
    "line, so this may be fine. Check that it looks at this quantity in every item of this list, "
    "that one wrong item stops the order, and that the list doesn't change afterwards."
)

# items.some(...), or for (const item of items) { ... }
_EACH = re.compile(r"\.\s?(?:some|every|find|findIndex|filter)(\()|\bfor\s?\([^();]{1,200}\sof\s")
# i.quantity < 1, n <= 0, i.quantity > 0, quantity >= MIN_QUANTITY
_LOW = r"[\w.]{0,40}(?:\b|_)(?:min|MIN)\w{0,40}"
_COMPARED = re.compile(rf"(?:<|>=)\s?(?:1\b|{_LOW})|(?:<=|>)\s?(?:0\b|{_LOW})")


def check(repo: Repo) -> list[Finding]:
    found = []
    for path, text in repo.files.items():
        if not is_code(path) or not _COMPARED.search(text):
            continue
        source, shift = parse(text), len(text) - len(text.removeprefix("\ufeff"))
        for match in islice(_EACH.finditer(source.bare), MAX_TESTS):
            opener = match.start(1) if match[1] else source.bare.find("{", match.end())
            closer = source.pairs.get(opener)
            if closer and _COMPARED.search(source.bare, opener, min(closer, opener + 2_000)):
                piece = next((p for p in source.pieces if p.start <= opener < p.end), None)
                end = (piece.end if piece else len(source.bare)) + shift
                found.append(seen("t05.unchecked-quantity", path, closer + shift, end, SEEN))
    return found
