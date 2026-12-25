"""Fixes for threat 11 (XSS): show a value as text instead of as HTML.

These use regular expressions, not a JavaScript parser. So each one must match the
whole piece of code it changes. Anything it does not recognise means: no fix.

A hostile file could make a regular expression try very many combinations. "*+" prevents
that: it never gives back what it matched. Large files get no fix at all.
"""

from __future__ import annotations

import re

from breaksec.models import Finding, Fix, Repo

RULES = ("breaksec.t11.react-dangerous-html", "breaksec.t11.dom-inner-html")

MAX_FILE_SIZE = 200_000  # characters

# Only these names are clearly plain text. For any other name, such as bio or title, the
# value may be meant as HTML, and the visitor would see its tags.
TEXT_NAME = (
    "(?:username|userName|user_name|displayName|display_name|firstName|first_name"
    "|lastName|last_name|fullName|full_name|nickname|email)"
)
PERSON = "(?:user|currentUser|profile|author|member|customer|player|owner)"
# username, user.name, post.author?.name, users[0]!.email
STEP = r"[A-Za-z_$][\w$]*(?:\[\w+\])?!?\??\."
PLAIN = rf"(?:{STEP})*(?:{TEXT_NAME}|{PERSON}!?\??\.name)(?![\w$])!?"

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
HTML_OBJECT = re.compile(rf"\{{\s*__html\s*:\s*({PLAIN})\s*+,?\s*+\}}")
ASSIGNMENT = re.compile(rf"([^=]+)\.innerHTML\s*=\s*({PLAIN});?")

# What the same file may put into the name: plain text, or only a type such as string.
TEXT = rf"""(?:{PLAIN}|"[^"<&\n]*"|'[^'<&\n]*')"""
TYPE = r"string(?:\s*+\|\s*+(?:null|undefined))*"
TEXT_SOURCE = re.compile(
    rf"\s*+\{{?\s*+(?:{TYPE}(?:\s*+=\s*+{TEXT})?|{TEXT})[^\S\n]*+(?:[;,)}}\n]|$)"
)

# With these, the file needs the browser to read the value as HTML: an editor, a function
# that strips tags or decodes "&amp;", or a <template>.
NEEDS_HTML = re.compile(
    r"\.(?:innerHTML|outerHTML|innerText|textContent)\b(?!\s*=[^=])|contentEditable"
    r"""|createElement\(\s*["'`](?:textarea|template|style|script)""",
    re.IGNORECASE,
)


def fix(repo: Repo, finding: Finding) -> Fix | None:
    text = repo.files[finding.path]
    if len(text) > MAX_FILE_SIZE:
        return None
    if finding.rule_id == "breaksec.t11.dom-inner-html":
        new_text = _use_text_content(text, finding)
        summary = "Write the value as text (textContent), not as HTML."
    else:
        new_text = _use_text_child(text, finding)
        summary = "Show the value as text, which React escapes, not as HTML."
    return Fix(finding.path, new_text, summary) if new_text else None


def _use_text_content(text: str, finding: Finding) -> str | None:
    match = ASSIGNMENT.fullmatch(text, finding.start, finding.end)
    if not match or NEEDS_HTML.search(text) or not _is_text(match[2], text):
        return None
    # An element found in the page can also be a <template>, <style> or <script>.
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
    if not (value and after and before) or not _is_text(value[1], text):
        return None
    tag, attributes = before[1], before[2] + after[1]
    if tag not in TEXT_TAGS or after[2] not in (None, tag):
        return None
    # "prose" is Tailwind's class for HTML content.
    if re.search(r"\b(children|contentEditable|prose)\b", attributes):
        return None
    element = f"<{tag}{attributes}>{{{value[1]}}}</{tag}>"
    return text[:tag_start] + element + text[after.end() :]


def _is_text(value: str, text: str) -> bool:
    """Check that nothing in this file puts something else into a value's last name."""
    name = re.split(r"\W+", value.rstrip("!"))[-1]
    # React state is set by calling a function, which is harder to follow. So: no fix.
    if re.search(rf"\[\s*{name}\s*,", text):
        return False
    # Every "name = ...", "name: ..." and name={...} has to be text.
    sources = re.finditer(rf"(?<![\w$]){name}[?!]?\s*[:=](?![=>])", text)
    return all(TEXT_SOURCE.match(text, m.end()) for m in sources)
