"""Threat 5: give the quantity in an order schema a lower limit.

`quantity: z.number()` becomes `quantity: z.number().int().positive()`. That refuses 0 and
1.5, so there is no fix if anything in the repo suggests that the shop uses such quantities.
"""

from __future__ import annotations

import re

from breaksec.models import Finding, Fix, Repo
from breaksec.safety import CODE_SUFFIXES

RULES = ("breaksec.t05.order-quantity-schema",)

_FIELD = re.compile(r"((?:quantity|qty)\s*:\s*z\.number\(\))")
# zod/mini has the same z.number(), but no .int() or .positive() behind it.
_ZOD = re.compile(
    r"""^import\s+(?:\{\s*z\s*\}|\*\s+as\s+z|z)\s+from\s+["']zod(?:/v[34])?["']""", re.M
)
_NOT_WHOLE = re.compile(
    r"""\b(?:kg|kilos?|kilograms?|grams?|lbs?|ounces?|lit(?:er|re)s?|met(?:er|re)s?|weight)\b
      | parseFloat\([^()\n]{0,80}(?:quantity|qty)
      | \bstep=[{"']{1,2}(?:any|0?\.)""",
    re.IGNORECASE | re.VERBOSE,
)
_ZERO = re.compile(r"\b(?:quantity|qty)\s{0,9}(?:[=!]==?|:)\s{0,9}0(?![\d.])", re.IGNORECASE)


def fix(repo: Repo, finding: Finding) -> Fix | None:
    text = repo.files[finding.path]
    if not _FIELD.fullmatch(text, finding.start, finding.end) or not _ZOD.search(text):
        return None
    code = [t for p, t in repo.files.items() if p.lower().endswith(tuple(CODE_SUFFIXES))]
    if any(_NOT_WHOLE.search(t) or _ZERO.search(t) for t in code):
        return None
    new_text = f"{text[: finding.end]}.int().positive(){text[finding.end :]}"
    return Fix(finding.path, new_text, "Accept only whole quantities of 1 or more.")
