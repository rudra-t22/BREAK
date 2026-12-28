"""What the case folders cannot show: login tokens, no leaks in reports, and speed."""

import json
import time
from base64 import urlsafe_b64encode
from pathlib import Path

import pytest

from breaksec.checks.secrets import t03_browser_secrets, t03_handed_over
from breaksec.checks.secrets.t03_browser_secrets import is_secret_name
from breaksec.models import Repo


def check(repo):
    return t03_browser_secrets.check(repo) + t03_handed_over.check(repo)


def lines(text, path="lib/a.ts"):
    return [f.line for f in check(Repo(Path(), {path: text}))]


def token(**payload):
    """Built here, so that no file in this repo looks like it holds a real key."""

    def part(data):
        return urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(payload)}.FAKEfakeFAKE"


# Different lengths, because the payload is not always a whole number of base64 groups.
@pytest.mark.parametrize("ref", ["a", "ab", "abc", "abcd"])
def test_service_role_token(ref):
    assert lines(f'const key = "{token(iss="supabase", ref=ref, role="service_role")}";') == [1]
    assert lines(f'const key = "{token(iss="supabase", ref=ref, role="anon")}";') == []


def test_local_supabase_token_is_public_knowledge():
    assert lines(f'const key = "{token(iss="supabase-demo", role="service_role")}";') == []


def test_service_role_token_behind_the_anon_name():
    text = f"NEXT_PUBLIC_SUPABASE_ANON_KEY={token(role='service_role')}\r\n"
    assert lines("A=1\r\n" + text, ".env") == [2]
    assert lines(text, ".env.example") == [1]  # a real key in a template is still a leak


@pytest.mark.parametrize(
    "name, secret",
    [
        ("GOOGLE_GENERATIVE_AI_API_KEY", True),
        ("AWS_SECRET_ACCESS_KEY", True),
        ("SUPABASE_SERVICE_KEY", True),
        ("OPENAI_KEY_2", True),
        ("RESEND_API_KEY", True),
        ("MONGODB_URI", True),
        ("UPSTASH_REDIS_REST_TOKEN", True),
        ("SLACK_WEBHOOK_URL", True),
        ("FIREBASE_DATABASE_URL", False),
        ("STRIPE_KEY", False),  # unclear: it is often the publishable key
        ("SECRET_SANTA_ENABLED", False),
        ("OPENAIR_KEY", False),
        ("EMAIL_KEY", False),
        ("API_URL", False),
    ],
)
def test_names(name, secret):
    assert is_secret_name(name) is secret


@pytest.mark.parametrize(
    "value, expected",
    [
        ("fake-value # replace before launch", [1]),
        ('"fake-value" # from your dashboard', [1]),
        ('"fake#value"', [1]),
        ("your-key-here # copy it from the dashboard", []),
        ("true", []),
        ('"false" # off for now', []),
        ("'", []),
    ],
)
def test_env_values(value, expected):
    assert lines(f"NEXT_PUBLIC_ADMIN_PASSWORD={value}", ".env") == expected


@pytest.mark.parametrize(
    "code, expected",
    [
        ('"postgres://app:Fake-Pass-1@db.fake.co:5432/app"', [1]),
        ('"mongodb+srv://app:Fake-Pass-1@db.fake.co/app"', [1]),
        ('"postgres://postgres:postgres@localhost:5432/app"', []),
        ('"postgres://user:password@db.fake.co/app"', []),
        ('"postgres://app:Fake-Pass-1@127.0.0.1/app"', []),
        ("`postgres://app:${password}@db.fake.co/app`", []),
        ('"https://db.fake.co:5432/a@b.co"', []),
        ('process.env["NEXT_PUBLIC_AUTH_PASSWORD"] === "true"', []),
        ('process.env.NEXT_PUBLIC_AUTH_PASSWORD === "Fake-Pass-1"', [1]),
        ("`-----BEGIN PRIVATE KEY-----\r\n  FAKEfakeFAKE1234\r\n`", [1]),
        ("`-----BEGIN PRIVATE KEY-----", []),
    ],
)
def test_code(code, expected):
    assert lines(f"const a = {code}") == expected


@pytest.mark.parametrize(
    "prefix",
    ["NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "PUBLIC_"]
    + ["NUXT_PUBLIC_", "GATSBY_"],
)
def test_every_public_prefix(prefix):
    env = Repo(Path(), {".env": f"{prefix}OPENAI_API_KEY=fake-value"})
    code = Repo(Path(), {"a.ts": f"const a = import.meta.env.{prefix}OPENAI_API_KEY"})
    for found in (check(env), check(code)):
        assert [f.line for f in found] == [1]
        assert prefix in found[0].message and prefix in found[0].guidance
    assert lines(f"const a = process.env.MY_{prefix}OPENAI_API_KEY") == []


def test_sveltekit_import():
    text = 'import {\n  PUBLIC_OPENAI_API_KEY,\n} from "$env/static/public";'
    assert lines(text) == [2]


def encoded(data):
    return urlsafe_b64encode(data).decode().rstrip("=")


ODD = [
    "eyJhbGciOiJI.eyJyb2x\u00e9IjoiYWJj",
    "eyJhbGciOiJI.eyJ\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9\u00e9",
]
ODD += ["eyJhbGciOiJI.eyJ" + "a" * n for n in range(8, 13)]  # every length of last group
ODD += ["eyJhbGciOiJI.eyJ____----", "eyJhbGciOiJI.eyJ====aaaa", "eyJhbGciOiJI."]
ODD += [
    "eyJhbGciOiJI." + encoded(b'{"' + data) for data in (b"\xff\xfe\x00" * 9, b'a":' + b"9" * 2900)
]
ODD += [
    "eyJhbGciOiJI." + encoded(b'{"a":' + b"[" * 2900),
    "eyJhbGciOiJI." + encoded(b'"text" 1 null'),
]
ODD += ["\ud800", "\x00", "\u2028", "\U0001f511", "\u0130" * 50, "9" * 5000, "[" * 5000]


@pytest.mark.parametrize("odd", ODD, ids=range(len(ODD)))
def test_odd_input_does_not_crash(odd):
    texts = [odd, f'const a = "{odd}";', f"NEXT_PUBLIC_{odd}={odd}", f"NEXT_PUBLIC_A={odd}"]
    texts += [f"sk_live_{odd}", f"<A b={{process.env.{odd}}} />", f'import {odd} from "./{odd}"']
    for text in texts:
        for path in ("a.ts", ".env", "next.config.js"):
            lines(text, path)  # must not raise


def test_reports_never_contain_the_key():
    key = "sk_live_FAKEfakeFAKE1234"
    code = f'const a = process.env.NEXT_PUBLIC_OPENAI_API_KEY ?? "{key}"; // {key}'
    env = f"NEXT_PUBLIC_API_KEY={key}"
    found = check(Repo(Path(), {"a.ts": code, ".env": env}))
    # Line 1 of a.ts has two different problems, so it is reported once for each.
    assert len(found) == 3 and len({f.rule_id for f in found if f.path == "a.ts"}) == 2
    assert "FAKE" not in repr(found)


HOSTILE = ["sk-", "sk-ant-", "eyJ", "eyJaaaaaaaa.", "SG.aaaaaaaaaaaa.", "re_aaaaaa_", "OPENAI_"]
HOSTILE += ["process.env.NEXT_PUBLIC_", "process.env.NEXT_PUBLIC_OPENAI_API_KEY ", " ", "/", "a"]
HOSTILE += ["-----BEGIN ", "-----BEGIN PRIVATE KEY----- ", "eyJ" + "a" * 5000 + "."]
HOSTILE += ["//process.env.NEXT_PUBLIC_OPENAI_API_KEY "]
HOSTILE += [
    "env:{",
    "import ",
    "import a from './a' ",
    "Response.json({",
    "={process.env.OPENAI_KEY}",
]
HOSTILE += ["{", "{ VITE_OPENAI_API_KEY, ", "import.meta.env.VITE_", '"process.env.A": ']
HOSTILE += ["const {VITE_OPENAI_KEY} = import.meta.env\n", "{" + "a," * 999]
HOSTILE += ["postgres://", "postgres://a:aaaa@", "<A b={process.env.OPENAI_API_KEY}/>\n"]
# Here A is a real client component, so every tag is looked at closely.
HOSTILE += ["import {A} from './c';" + "<A b={process.env.OPENAI_API_KEY}/>" * 5000]
HOSTILE += ["Response.json({a: process.env.OPENAI_API_KEY}) "]
HOSTILE += ["sk_live_xxxxxxxxxxxx ", "eyJaaaaaaaa." + "eyJ" + "a" * 3990 + " ", "NEXT_PUBLIC_A="]


@pytest.mark.parametrize("piece", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_files_are_not_slow(piece):
    text = piece * (200_000 // len(piece))
    start = time.process_time()
    check(
        Repo(
            Path(),
            {
                "a.ts": text,
                "next.config.js": text,
                "vite.config.ts": text,
                "c.ts": "'use client'",
                ".env": text,
                "b/.env": "NEXT_PUBLIC_A=" + text,
            },
        )
    )
    assert time.process_time() - start < 2
