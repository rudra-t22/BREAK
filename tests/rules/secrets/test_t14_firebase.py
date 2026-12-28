"""Hostile and unusual Firebase rules files. The ordinary cases are in t14-firebase-*/."""

import time
from pathlib import Path

import pytest

from breaksec.checks.secrets import t14_firebase
from breaksec.models import Repo

HEAD = "service cloud.firestore { match /databases/{database}/documents {\n"


def check(text, name="firestore.rules"):
    return t14_firebase.check(Repo(Path(), {name: text}))


HOSTILE = {
    "long": HEAD + "match /a/{b} { allow read: if request.auth != null; }\n" * 3_700,
    "open brackets": HEAD + "allow read: if " + "(" * 200_000,
    "deep brackets": HEAD + "allow read: if " + "(" * 5_000 + "true" + ")" * 5_000 + ";",
    "deep blocks": HEAD + "match /a { " * 18_000,
    "open comments": HEAD + "/* " * 60_000,
    "open strings": HEAD + "'\\" * 90_000,
    "slashes": HEAD + "/{" * 99_000,
    "calls itself": HEAD + "function f() { return f() || f(); } allow read: if f();",
    "grows": HEAD + "function f(a) { return f(a && a && a && a); } allow read: if f(true);",
    "huge function": HEAD
    + "function f(a) { return "
    + "a && " * 9_000
    + "a; }"
    + "allow read: if f("
    + "x+" * 9_000
    + "x);",
    "many allows": HEAD
    + "function f() { return "
    + "true && " * 9_000
    + "true; }"
    + "allow read: if f();" * 4_000,
    "copied lets": HEAD
    + "function f() { let a = "
    + "x " * 20_000
    + ";"
    + "let b = a;" * 5_000
    + "return b; }",
    "too big": HEAD + " " * 300_000,
}


@pytest.mark.parametrize("text", HOSTILE.values(), ids=HOSTILE)
def test_hostile_files_are_quick(text):
    start = time.process_time()
    check(text)
    check(text, "database.rules.json")
    assert time.process_time() - start < 5


def test_too_complex_is_said_out_loud():
    (finding,) = check(HOSTILE["deep blocks"][:100_000])
    assert finding.rule_id == t14_firebase.NOT_CHECKED


def test_messages_hold_no_text_from_the_repo():
    text = HEAD + "match /s3cretname/{id} { allow read, write: if true; } } }"
    (finding,) = check(text)
    assert "s3cret" not in finding.message + finding.guidance


def test_other_rules_files_are_left_alone():
    assert check('SUBSYSTEM=="usb", MODE="0666"\n', "99-usb.rules") == []
