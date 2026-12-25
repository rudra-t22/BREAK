"""Fixes for threat 11 (XSS): show a value as text instead of as HTML.

These use regular expressions, not a JavaScript parser. So each one must match the
whole piece of code it changes. Anything it does not recognise means: no fix.
"""

from __future__ import annotations

import re

from breaksec.models import Finding, Fix, Repo

RULES = ("breaksec.t11.react-dangerous-html", "breaksec.t11.dom-inner-html")

# A variable or a property path: name, user.name, props.user?.name, users[0].name
SIMPLE = r"[A-Za-z_$][\w$]*(?:!?\??\.[A-Za-z_$][\w$]*|!?\[\w+\])*!?"

# Names of values that are probably meant to be HTML. As text, the tags would show.
HTML_NAME = re.compile(
    r"html|content|markdown|markup|md$|mdx|body|render|rich|snippet|template|embed|svg|icon"
    r"|highlight|format|article|excerpt|code|css|style|script|translat|i18n",
    re.IGNORECASE,
)

# Elements that may hold text. Others, such as script, img and tr, are left alone.
TEXT_TAGS = set(
    "a abbr address article aside b blockquote button caption cite code dd div dt em"
    " figcaption footer h1 h2 h3 h4 h5 h6 header i label legend li main mark nav p pre q"
    " s section small span strong sub summary sup td th time u".split()
)

# JSX attributes: name, name="text" or name={code}. The code may hold strings and one
# more level of braces. No {...spread}, because it could contain children.
STRING = r""""[^"\n]*"|'[^'\n]*'"""
CODE = rf"""(?:[^{{}}"'`/]|{STRING})"""
ATTRIBUTES = rf"(?:\s+[A-Za-z][\w:-]*(?:=(?:{STRING}|\{{(?:{CODE}|\{{{CODE}*\}})*\}}))?)*"
OPENING = re.compile(rf"<([a-z][a-z0-9]*)({ATTRIBUTES})\s+dangerouslySetInnerHTML=\{{\s*")
CLOSING = re.compile(rf"\s*\}}({ATTRIBUTES})\s*(?:/>|>\s*</([a-z][a-z0-9]*)\s*>)")
HTML_OBJECT = re.compile(rf"\{{\s*__html\s*:\s*({SIMPLE})\s*,?\s*\}}")
ASSIGNMENT = re.compile(rf"([^=]+)\.innerHTML(\s*=\s*)({SIMPLE});?")


def fix(repo: Repo, finding: Finding) -> Fix | None:
    text = repo.files[finding.path]
    if finding.rule_id == "breaksec.t11.dom-inner-html":
        new_text = _use_text_content(text, finding)
        summary = "Write the value as text (textContent), not as HTML."
    else:
        new_text = _use_text_child(text, finding)
        summary = "Show the value as text, which React escapes, not as HTML."
    return Fix(finding.path, new_text, summary) if new_text else None


def _use_text_content(text: str, finding: Finding) -> str | None:
    match = ASSIGNMENT.fullmatch(text, finding.start, finding.end)
    if not match or _may_be_html(match[3], text):
        return None
    # A <template>, <style> or <script> needs its content parsed, not shown.
    if re.search("template|style|script", match[1], re.IGNORECASE):
        return None
    dot = match.end(1)
    return text[:dot] + ".textContent" + text[dot + len(".innerHTML") :]


def _use_text_child(text: str, finding: Finding) -> str | None:
    """Turn <p dangerouslySetInnerHTML={{ __html: x }} /> into <p>{x}</p>."""
    value = HTML_OBJECT.fullmatch(text, finding.start, finding.end)
    after = CLOSING.match(text, finding.end)
    # The element starts at the nearest "<tag" before the finding. If that guess is
    # wrong, for example a "<" inside an attribute, OPENING does not match.
    tag_start = max((m.start() for m in re.finditer("<[a-z]", text[: finding.start])), default=0)
    before = OPENING.fullmatch(text, tag_start, finding.start)
    if not (value and after and before) or _may_be_html(value[1], text):
        return None
    tag, attributes = before[1], before[2] + after[1]
    if tag not in TEXT_TAGS or after[2] not in (None, tag):
        return None
    if re.search(r"\s(children|contentEditable)\b", attributes):
        return None
    element = f"<{tag}{attributes}>{{{value[1]}}}</{tag}>"
    return text[:tag_start] + element + text[after.end() :]


def _may_be_html(value: str, text: str) -> bool:
    if HTML_NAME.search(value):
        return True
    # For a plain variable, also look at what this file puts into it. Only another
    # simple value or a string without tags is clearly text. ("name={" is a JSX attribute.)
    is_text = re.compile(rf"""\s*(?:{SIMPLE}|"[^"<&\n]*"|'[^'<&\n]*')\s*(?:[;,)}}\n]|$)""")
    for match in re.finditer(
        rf"(?<![\w$.]){re.escape(value)}\s*(?::[^=;\n]*)?\+?=(?![=>{{])", text
    ):
        found = is_text.match(text, match.end())
        if not found or HTML_NAME.search(found[0]):
            return True
    return False
