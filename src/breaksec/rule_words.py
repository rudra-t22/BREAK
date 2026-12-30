"""Which rule files can find something in a file?

Trying every rule on every file takes most of a scan's time. But a rule can only match a file
that contains certain words: without the text "innerHTML", nothing can write to innerHTML. So
each file is scanned only with the rules whose words it has.

Leaving out a word means missing a bug, so tests/core/test_speed_of_runs.py reads every rule
and checks that each thing it looks for passes. A rule file that is not listed sees every file.
Change the words if you change a rule.
"""

from __future__ import annotations

import re
from collections.abc import Callable

# Prices and quantities: a request (or a browser that saves data), and also some amount.
_REQUEST = re.compile(
    r"(?i)\bjson\s*\(|formData|\bbody\b|\bquery\b|searchParams|use server|\bpayload\b"
    r"|createServerFn|onCall"
)
_SAVES = re.compile(
    r"\.\s*(?:insert|update|upsert|create|createMany|set|values|add|insertOne)\s*\(|\baddDoc\s*\("
)
_AMOUNT = re.compile(
    r"(?i)price|cost|amount|cents|fee|total|discount|currency|(?:hour|dai|night|week|month)ly_?rate"
    r"|rate_?per|per_?(?:night|day|hour|seat|ticket|unit|item|person)|stock|inventory|balance"
    r"|credits|points|seats|spots|available|remaining|quantity|qty|tickets|guests|nights|units"
    r"|attendees|count|days|people|fare|surcharge|percent_?off|increment|\$inc\b"
    r"|\bupdate\s+\S{1,60}\s+set\b"
)


def may_have_amounts(text: str) -> bool:
    asks = _REQUEST.search(text) or ("use client" in text and _SAVES.search(text))
    return bool(asks and _AMOUNT.search(text))


# AI: a prompt, a model's answer or a tool.
_AI = re.compile(
    r"(?i:system|developer|instructions|\bmodel\b|choices|output_text|generateContent"
    r"|(?:generate|stream)(?:Text|Object)|use(?:Chat|Completion|Object)|\btool\s*\(|openai"
    r"|anthropic|openrouter|groq|googleapis|mistral)"
    # A name such as askOurAI. Without \b and (?>...), a long word such as getgetget... would be
    # read to its end again from every "get" in it: 20,000 characters took 2 seconds. Now each
    # word is read once: from its start to its first such verb, and from there to its end.
    r"|\b(?>\w*?(?:ask|call|query|run|prompt|get|fetch|generate))"
    r"\w*?(?:AI|Ai|LLM|Llm|GPT|Gpt|Claude|Gemini|Anthropic|Model)"
)


def may_have_ai(text: str) -> bool:
    return bool(_AI.search(text))


# The functions below look for plain words, in lower case, anywhere in the text.
def _any(text: str, words: str) -> bool:
    return any(word in text for word in words.split())


def may_have_codes(text: str) -> bool:
    return _any(text.lower(), "random nanoid date.now insertid lastinsertrowid lastid")


def may_have_quantity_schema(text: str) -> bool:
    text = text.lower()
    # z.number(), Type.Integer() or { "type": "number" }
    number = """number( int( int32( integer "number" 'number'"""
    names = "quantity qty seats tickets guests nights attendees count days hours weeks units"
    names += " people persons adults children copies pieces boxes bottles cups jars packs bags"
    names += " portions servings slices spots places slots rooms many"
    shop = (
        "cart basket checkout purchase booking reservation quote orders order_ orderitem orderline"
    )
    return _any(text, number) and _any(text, f"{names} {shop}")


_HTML = (
    "__html dangerouslysetinnerhtml innerhtml outerhtml insertadjacenthtml sethtml .html("
    " createcontextualfragment domparser bindpopup bindtooltip setpopupcontent settooltipcontent"
    " divicon infowindow srcdoc <script rehyperaw text/html image/svg"
)
# $box.append("<b>...") in jQuery, and res.send("<b>...") in Express: a text that starts with a tag
_SENDS_TAG = re.compile(
    r"\b(?:append|prepend|before|after|replacewith|send|end)\b[^\"'`(]{0,99}"
    r"\([^\"'`(<]{0,200}[\"'`(]\s*<"
)
# What a visitor can choose: the address of the page, or a website in a profile
_CHOSEN = re.compile(
    r"searchparams|\.\s*query\b|website|homepage|portfolio|personal_?site"
    r"|location\s*\??\.\s*(?:hash|search)"
)


def may_have_html(text: str) -> bool:
    text = text.lower()
    if _any(text, _HTML) or ("document" in text and "write" in text):
        return True
    opens_link = _any(text, "location open href <iframe") and _CHOSEN.search(text)
    return bool(opens_link or _SENDS_TAG.search(text))


def may_have_sanitizer(text: str) -> bool:
    text = text.lower()
    return _any(text, "sanitize escape xss") and _any(
        text, "__html innerhtml insertadjacenthtml response"
    )


# Roughly the slowest rules first: _parts starts with the files that need them. The order only
# changes speed, never what is found.
NEEDED: dict[str, Callable[[str], bool]] = {
    "t04-t05-request-values.yaml": may_have_amounts,
    "t10-prompt-injection.yaml": may_have_ai,
    "t11-xss.yaml": may_have_html,
    "t05-quantity-schema.yaml": may_have_quantity_schema,
    "weak-sanitizer.yaml": may_have_sanitizer,
    "login-codes.yaml": may_have_codes,
}
