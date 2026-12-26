"""What the case folders cannot show: login tokens, no leaks in reports, and speed."""

import json
import time
from base64 import urlsafe_b64encode
from pathlib import Path

import pytest

from breaksec.checks.secrets.t03_browser_secrets import check, is_secret_name
from breaksec.models import Repo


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
        ("STRIPE_KEY", False),  # unclear: it is often the publishable key
        ("SECRET_SANTA_ENABLED", False),
        ("OPENAIR_KEY", False),
        ("EMAIL_KEY", False),
        ("API_URL", False),
    ],
)
def test_names(name, secret):
    assert is_secret_name(name) is secret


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
HOSTILE += ["sk_live_xxxxxxxxxxxx ", "eyJaaaaaaaa." + "eyJ" + "a" * 3990 + " ", "NEXT_PUBLIC_A="]


@pytest.mark.parametrize("piece", HOSTILE, ids=range(len(HOSTILE)))
def test_hostile_files_are_not_slow(piece):
    text = piece * (200_000 // len(piece))
    start = time.perf_counter()
    check(Repo(Path(), {"a.ts": text, ".env": text, "b/.env": "NEXT_PUBLIC_A=" + text}))
    assert time.perf_counter() - start < 2
