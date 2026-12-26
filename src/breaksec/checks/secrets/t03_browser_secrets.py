"""Threat 3: secret API keys that reach the browser.

Two problems, both found line by line:
1. A secret behind a public name. Next.js copies the value of every NEXT_PUBLIC_
   variable into the JavaScript it sends to visitors. The `env` block of next.config
   does the same for any name.
2. A secret key written in the code itself, recognised by its format.

Not reported: `process.env.SOME_SECRET` in a "use client" file. Next.js replaces it with
undefined there, so the feature is broken, but nothing leaks. t03_handed_over.py looks for
server code that gives such a secret to the browser.
"""

from __future__ import annotations

import re
from base64 import urlsafe_b64decode
from pathlib import PurePosixPath

from breaksec.checks.secrets.env_files import is_env_file, is_template
from breaksec.models import Finding, Label, Repo
from breaksec.safety import CODE_SUFFIXES

PUBLIC_NAME = "breaksec.t03.secret-in-public-variable"
KEY_IN_CODE = "breaksec.t03.secret-key-in-code"

# These patterns run on hostile files. So every repeat either has an upper limit or can
# only start at the beginning of a word, which keeps the time in step with the file size.
# re.ASCII: otherwise \w also matches letters such as é, which no key or token contains.
_READ = re.compile(
    r"process\s{0,9}\??\.\s{0,9}env\s{0,9}(?:\??\.\s{0,9}|(?:\?\.)?\[\s{0,9}[\"'`])"
    r"NEXT_PUBLIC_(\w{1,100})\b"
    # Compared with "true", it is an on/off setting and not a secret.
    r"(?![\"'`]?\]?\s{0,9}[!=]==?\s{0,9}[\"'`](?:true|false|1|0)[\"'`])",
    re.ASCII,
)
_SET = re.compile(r"\s*(?:export\s+)?NEXT_PUBLIC_(\w{1,100})\s*=(.*)", re.ASCII)
_ON_OFF = {"true", "false", "1", "0"}

# The first `env: { ... }` of next.config, and the names in it.
_CONFIG_ENV = re.compile(r"\benv\s{0,9}:\s{0,9}\{[^}]{0,5000}", re.ASCII)
_CONFIG_NAME = re.compile(r"\b(\w{1,100})[\"']?\s{0,9}:", re.ASCII)

# Services whose API keys are always secret. Services that also have keys for the browser
# (Firebase, Google Maps, PostHog, Mapbox, Algolia...) are left out on purpose.
_PRIVATE_SERVICES = (
    "OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GENERATIVE_AI|GROQ|MISTRAL|COHERE|DEEPSEEK"
    "|OPENROUTER|PERPLEXITY|TOGETHER|TOGETHER_AI|FIREWORKS|REPLICATE|HUGGINGFACE|HUGGING_FACE"
    "|HF|ELEVENLABS|ELEVEN_LABS|XAI|GROK|AI|LLM|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO"
    "|GITHUB|SLACK|NOTION|AIRTABLE|PINECONE|RAPIDAPI|RAPID_API|TAVILY|DEEPGRAM|ASSEMBLYAI"
    "|SERPAPI|SERPER|FIRECRAWL|STABILITY|CEREBRAS|LANGSMITH|LANGCHAIN|VERCEL|CLOUDFLARE"
)
# The name must END in something secret. So NEXT_PUBLIC_PASSWORD_MIN_LENGTH and
# NEXT_PUBLIC_OPENAI_MODEL stay quiet.
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:"
    r"SECRET(?:_ACCESS)?(?:_KEY|_TOKEN)?|SERVICE_?ROLE(?:_KEY|_TOKEN)?|SERVICE_KEY"
    r"|(?:PRIVATE|ADMIN|ENCRYPTION|SIGNING|RESTRICTED|MASTER)(?:_API)?_?KEY"
    r"|PASSWORD|PASSWD|PASSPHRASE|(?:AUTH|BOT|ADMIN|REST|REST_API)_TOKEN"
    r"|(?:SLACK|DISCORD)_WEBHOOK(?:_URL)?"  # whoever knows the address can post
    # Firebase's database address is public: its security rules protect the data.
    r"|(?<!FIREBASE_)(?:DATABASE|DB|POSTGRES|POSTGRESQL|MONGO|MONGODB|REDIS|MYSQL)_(?:URL|URI)"
    r"|CONNECTION_STRING"
    rf"|(?:{_PRIVATE_SERVICES})(?:_API|_ACCESS|_SECRET)?_?(?:KEY|TOKEN)"
    r")(?:_(?:DEV|TEST|LIVE|PROD|PRODUCTION|STAGING|\d{1,3}))?$",
    re.IGNORECASE | re.ASCII,
)

# Provider -> format. Minimum lengths are below the real ones, so shortened keys count too.
_KEY_FORMATS = {
    "Stripe or Clerk": r"[sr]k_(?:live|test)_[A-Za-z0-9]{12}",
    "webhook signing": r"whsec_[A-Za-z0-9+/]{12}",
    "Supabase": r"sb_secret_[\w-]{12}",
    "Anthropic": r"sk-ant-[\w-]{12}",
    # Without proj- and so on, dashes are not allowed: sk-folding-cube is a CSS class.
    "OpenAI-style": r"sk-(?:(?:proj|svcacct|admin|or-v1)-[\w-]{12}|[A-Za-z0-9]{16})",
    "AWS": r"(?:AKIA|ASIA)[A-Z0-9]{12}",
    "GitHub": r"(?:gh[pousr]_[A-Za-z0-9]{12}|github_pat_\w{12})",
    "Resend": r"re_[A-Za-z0-9]{6,12}_(?=[a-z]{0,40}[A-Z0-9])[A-Za-z0-9]{12}",
    "SendGrid": r"SG\.[\w-]{12,40}\.[\w-]{12}",
    "Slack": r"(?:xox[abeoprs]|xapp)-[\w-]{12}",
    "Groq": r"gsk_[A-Za-z0-9]{12}",
    "Hugging Face": r"hf_[A-Za-z0-9]{16}",
    "xAI": r"xai-[A-Za-z0-9]{12}",
    "Perplexity": r"pplx-[A-Za-z0-9]{12}",
    "Replicate": r"r8_[A-Za-z0-9]{12}",
    # The host needs a dot, and must not be this computer: local passwords are no secret.
    "database": (
        r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:@/\"'`]{0,100}"
        r":[^\s:@/\"'`$]{4,100}@(?!127\.|0\.0\.|host\.docker\.)[\w-]{1,63}\.[\w.-]{2,200}"
    ),
    # The key itself must follow, because harmless code often mentions only the header.
    "private": r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----\\n[A-Za-z0-9+/]{12}",
}
_KEYS = [
    (name, re.compile(rf"(?<![\w-])(?:{pattern})[\w+/=-]{{0,300}}", re.ASCII))
    for name, pattern in _KEY_FORMATS.items()
]
# A login token has three parts: header.payload.signature. We only need the payload.
_JWT = re.compile(r"(?<![\w-])eyJ[\w-]{8,1000}\.(eyJ[\w-]{8,4000})", re.ASCII)

# Good enough without a parser. The // in "https://..." or "//api..." is not a comment.
_COMMENT = re.compile(r"^\s*(?:\{?/\*|\*)|(?:^|(?<=[\s;,(){}]))//")

_PLACEHOLDER = re.compile(
    r"your|x{4}|\*{3}|\.{3}|<|placeholder|change.?me|replace|example|insert|paste|_here|-here"
    r"|dummy|test.?key|:pass(?:word)?@",
    re.IGNORECASE,
)


def is_secret_name(name: str) -> bool:
    """`name` may leave out NEXT_PUBLIC_."""
    return bool(_SECRET_NAME.search(name))


def secret_provider(line: str) -> str | None:
    """Whose secret key is written in this line? None if there is none."""
    for provider, pattern in _KEYS:
        if any(not _PLACEHOLDER.search(key[0]) for key in pattern.finditer(line)):
            return provider
    if any(_is_service_role(token[1]) for token in _JWT.finditer(line)):
        return "Supabase service_role"
    return None


def _is_service_role(payload: str) -> bool:
    """Supabase's older keys are tokens that only differ in the role inside them."""
    # Base64 works in groups of 4 characters. We drop an incomplete last group, which can
    # hold the closing quote of "service_role", so we don't look for that quote.
    text = urlsafe_b64decode(payload[: len(payload) // 4 * 4])
    # "supabase-demo" is the key of every local Supabase, printed in its public docs.
    return b'"service_role' in text and b'"supabase-demo"' not in text


def finding(rule_id: str, path: str, line: int, message: str) -> Finding:
    guidance = (
        "Replace (rotate) the key at the provider and revoke the old one: treat it as leaked, "
        "and remember that it stays in Git history. Keep the new key in an environment "
        "variable without NEXT_PUBLIC_, and move the call that needs it to the server (a route "
        "handler or server action) that checks who is asking."
    )
    cwe = "CWE-540: Inclusion of Sensitive Information in Source Code"
    if rule_id == KEY_IN_CODE:
        cwe = "CWE-798: Use of Hard-coded Credentials"
    owasp = "A07:2025 Authentication Failures"
    return Finding(rule_id, path, line, message, guidance, Label.DETECT_ONLY, cwe, owasp)


def _env_value(raw: str) -> str:
    """The value without its quotes or the comment after it."""
    raw = raw.strip()
    if raw[:1] in ("'", '"', "`"):
        return raw[1:].split(raw[0])[0]
    return raw.split("#")[0].strip()


def _check_env_line(path: str, number: int, line: str) -> list[Finding]:
    match = _SET.match(line)
    if not match:
        return []
    value = _env_value(match[2])
    if not value or value.lower() in _ON_OFF or _PLACEHOLDER.search(value):
        return []
    # The value counts too: people paste a secret key into NEXT_PUBLIC_SUPABASE_ANON_KEY.
    if not is_secret_name(match[1]) and not secret_provider(value):
        return []
    message = (
        "This variable holds a secret, but its name starts with NEXT_PUBLIC_. Next.js copies "
        "such values into the JavaScript that every visitor downloads."
    )
    return [finding(PUBLIC_NAME, path, number, message)]


def _config_env_lines(path: str, text: str) -> set[int]:
    """Lines of next.config that put a secret in its `env` block."""
    block = _CONFIG_ENV.search(text)
    if not block or not PurePosixPath(path).name.startswith("next.config."):
        return set()
    first = text.count("\n", 0, block.start()) + 1
    return {
        number
        for number, line in enumerate(block[0].split("\n"), start=first)
        if any(is_secret_name(name[1]) for name in _CONFIG_NAME.finditer(without_comment(line)))
    }


def without_comment(line: str) -> str:
    comment = _COMMENT.search(line)
    return line[: comment.start()] if comment else line


def _check_code_line(path: str, number: int, line: str) -> list[Finding]:
    findings = []
    if any(is_secret_name(read[1]) for read in _READ.finditer(without_comment(line))):
        message = (
            "This reads a secret from a NEXT_PUBLIC_ variable. Next.js replaces it with the "
            "value itself, so any visitor can read the secret if this code reaches the browser."
        )
        findings.append(finding(PUBLIC_NAME, path, number, message))
    # Comments count here: a key in a comment is just as readable in Git.
    provider = secret_provider(line)
    if provider:
        message = (
            f"A secret key or password ({provider}) is written in the code, so everyone "
            "who can read the repo has it. In code that runs in the browser it is worse: "
            "every visitor has it."
        )
        findings.append(finding(KEY_IN_CODE, path, number, message))
    return findings


def _check_code(path: str, text: str) -> list[Finding]:
    findings = []
    config_lines = _config_env_lines(path, text)
    lines = text.split("\n")
    for number, line in enumerate(lines, start=1):
        # A private key starts on the line after its header, so look at both together.
        if line.rstrip().endswith("PRIVATE KEY-----") and number < len(lines):
            line = line.rstrip() + "\\n" + lines[number].strip()
        found = _check_code_line(path, number, line)
        if number in config_lines and not any(f.rule_id == PUBLIC_NAME for f in found):
            message = (
                "This secret is in the `env` block of next.config. Next.js copies its value into "
                "all code that uses it, including code that is sent to the browser."
            )
            found.append(finding(PUBLIC_NAME, path, number, message))
        findings += found
    return findings


def check(repo: Repo) -> list[Finding]:
    findings = []
    for path, text in repo.files.items():
        text = text.removeprefix("\ufeff")
        # Not splitlines(): it also splits on rare characters that editors don't count.
        if is_env_file(path) or is_template(path):
            for number, line in enumerate(text.split("\n"), start=1):
                findings += _check_env_line(path, number, line)
        elif PurePosixPath(path).suffix.lower() in CODE_SUFFIXES:
            findings += _check_code(path, text)
    return findings
