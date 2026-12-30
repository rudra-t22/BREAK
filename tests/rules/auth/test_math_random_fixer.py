"""Fast checks of when the fixer patches, and when it must refuse. No Semgrep needed."""

import time
from pathlib import Path

import pytest

from breaksec.fixers.auth.math_random_code import RULES, fix
from breaksec.models import Finding, Label, Repo

FLOOR = "Math.floor(100000 + Math.random() * 900000)"
NEXT = '{"dependencies": {"next": "16.0.0"}}'
IMPORT = 'import { randomInt } from "node:crypto";\n'


def run(text, path="lib/otp.ts", **others):
    files = {path: text, "package.json": NEXT} | {
        k.replace("__", "/") + ".ts": v for k, v in others.items()
    }
    at = text.index("Math.random()")
    finding = Finding(RULES[0], path, 1, "", "", Label.AUTO_FIX, "", "", at, at + 13)
    result = fix(Repo(Path(), files), finding)
    return result and result.new_text


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (FLOOR, "randomInt(100000, 1000000)"),
        ("Math.floor(Math.random() * 900_000 + 100_000)", "randomInt(100000, 1000000)"),
        ("Math.floor(Math.random() * 1e6)", "randomInt(0, 1000000)"),
        ("Math.floor(Math.random() * 900000) + 100000", "randomInt(0, 900000) + 100000"),
        ("Math.floor(100000 + Math.random() * 899999)", "randomInt(100000, 999999)"),
        (
            "Math.floor(Math.random() * (999999 - 100000 + 1) + 100000)",
            "randomInt(100000, 1000000)",
        ),
        ("Math.floor(Math.random() * (999999 - 100000))", "randomInt(0, 899999)"),
    ],
)
def test_keeps_the_same_range(old, new):
    assert run(f"export const otp = {old};\n") == f"{IMPORT}export const otp = {new};\n"


@pytest.mark.parametrize(
    "value",
    [
        "Math.floor(1000 + Math.random() * 9000)",  # too short
        "Math.floor(100000 + Math.random() * 900)",  # 6 digits, but only 900 codes
        f"Math.floor(Math.random() * {2**48})",  # too large for randomInt
        "Math.floor(Math.random() * max)",
        "Math.floor(Math.random() * 1000000 * 2)",
        "Math.round(Math.random() * 1000000)",
        "my.Math.floor(Math.random() * 1000000)",
        "Math.random().toString(36)",
    ],
)
def test_refuses_other_shapes(value):
    assert run(f"export const otp = {value};\n") is None


@pytest.mark.parametrize(
    "start",
    [
        '"use server";\n\n',
        "// a comment\n'use server'\n",
        '#!/usr/bin/env node\n/* licence\n */\n"use strict";\n',
    ],
)
def test_import_goes_below_directives_and_comments(start):
    new = run(f"{start}export const otp = {FLOOR};\n")
    assert new == f"{start}{IMPORT}export const otp = randomInt(100000, 1000000);\n"


def test_keeps_windows_line_endings():
    assert run(f"export const otp = {FLOOR};\r\n").startswith(IMPORT.replace("\n", "\r\n"))


def test_reuses_an_existing_import():
    head = 'import { randomBytes, randomInt } from "crypto";\n'
    new = run(f"{head}export const otp = {FLOOR};\n")
    assert new == f"{head}export const otp = randomInt(100000, 1000000);\n"


@pytest.mark.parametrize(
    "text",
    [
        f'"use client";\nexport const otp = {FLOOR};',
        f'export const runtime = "edge";\nexport const otp = {FLOOR};',
        f'export const runtime: ServerRuntime = "edge";\nexport const otp = {FLOOR};',
        f"module.exports.otp = {FLOOR};",
        f"export const randomInt = 1, otp = {FLOOR};",
        f'import {{ randomInt as r }} from "crypto";\nexport const otp = {FLOOR};',
        f"{IMPORT}export function f(randomInt) {{ const otp = {FLOOR}; }}",
        f"/*\n{IMPORT}*/\nexport const otp = {FLOOR};",
        f"// @ts-ignore\nexport const otp = {FLOOR};",
    ],
)
def test_refuses_files_where_the_import_could_break(text):
    assert run(text) is None


def test_refuses_code_that_reaches_the_browser_or_edge():
    text = f"export const otp = () => {FLOOR};\n"
    client = '"use client";\nimport { x } from "@/lib/helpers";\n'
    assert run(text, app__page=client, lib__helpers='export * from "./otp";') is None
    assert run(text, app__layout='import "../lib/otp"; export const runtime = "edge";') is None
    assert run(text, middleware='import { otp } from "./lib/otp";') is None
    assert run(text, path="pages/login.tsx") is None
    assert (
        run(text, path="lib/auth/index.ts", app__page='"use client"; import "../lib/auth";') is None
    )
    # The browser only calls a "use server" file, so what that file imports stays on the server.
    action = '"use server";\nimport { otp } from "./helpers";'
    assert run(text, app__page=client, lib__helpers='"use server";\nimport "./otp";', x=action)
    assert run(text, path="pages/api/otp.ts")


@pytest.mark.parametrize(
    "packages",
    [
        {},
        {"package.json": '{"dependencies": {"vite": "8.0.0"}}'},
        {"package.json": "not JSON"},
        {"package.json": "[" * 100_000},
        # The nearest package.json decides.
        {"package.json": NEXT, "lib/package.json": '{"name": "shared"}'},
        {"package.json": NEXT, "lib/package.json": '{"peerDependencies": {"next": "*"}}'},
    ],
)
def test_refuses_code_outside_a_nextjs_app(packages):
    text = f"export const otp = {FLOOR};\n"
    at = text.index("Math.random()")
    finding = Finding(RULES[0], "lib/a.ts", 1, "", "", Label.AUTO_FIX, "", "", at, at + 13)
    assert fix(Repo(Path(), {"lib/a.ts": text} | packages), finding) is None


@pytest.mark.parametrize(
    "load",
    [
        "import(`../lib/otp`)",
        'import("../lib/otp")',
        "import(`../lib/${name}`)",
        "import(path)",
        'import("../lib/" + name)',
        'import(/* webpackChunkName: "a" */ "../lib/otp")',
    ],
)
def test_notices_dynamic_imports_in_the_browser(load):
    text = f"export const otp = () => {FLOOR};\n"
    assert run(text, app__page=f'"use client";\nconst otp = await {load};') is None
    assert run(text, app__page='"use client";\nconst x = await import("./other");')


def test_refuses_huge_files():
    assert run(f"export const otp = {FLOOR};\n" + " " * 200_000) is None


# Each of these makes some regular expression try again and again if it is ambiguous.
@pytest.mark.parametrize(
    ("start", "piece"),
    [
        ("import {", "randomInt,"),  # took over a minute before
        ("import {", "randomInt "),
        ("", "import {"),
        ("", "import {randomInt,"),
        ("", "import("),
        ("import(", " "),
        ("", "from "),
        ("", " "),
        ("", "\n"),
        ("", "/*"),
        ("", "//\n"),
        ("", "'use x'"),
        ("", "Math.floor("),
        ("Math.floor(", "9"),
        ("Math.floor(1", "_1"),
        ("Math.floor(Math.random() * (1", " "),
    ],
)
def test_hostile_files_are_not_slow(start, piece):
    def hostile(size):
        return start + piece * (size // len(piece))

    began = time.process_time()
    run(f"{hostile(190_000)}\nMath.floor(1 + Math.random() * 1000000)")
    run(f"export const a = {FLOOR};\n{hostile(190_000)}")
    run(f"export const a = {FLOOR};", app__page=f'"use client";{hostile(1_000_000)}')
    assert time.process_time() - began < 5


@pytest.mark.parametrize(
    "path",
    ["public/otp.js", "public/js/otp.mjs", "public/login.html", "widgets/login.html", "a.vue"],
)
def test_no_fix_for_a_file_that_the_browser_gets_as_it_is(path):
    assert run(f'import a from "./a.js";\nexport const otp = {FLOOR};\n', path) is None


def test_the_public_folder_of_an_app_in_a_subfolder():
    text = f"export const otp = {FLOOR};\n"
    others = {"web/package.json": NEXT}
    at = text.index("Math.random()")
    finding = Finding(RULES[0], "web/public/otp.js", 1, "", "", Label.AUTO_FIX, "", "", at, at + 13)
    assert fix(Repo(Path(), {"web/public/otp.js": text} | others), finding) is None


@pytest.mark.parametrize("path", ["app/api/public/route.ts", "lib/public/otp.ts"])
def test_server_code_in_a_folder_called_public_is_still_fixed(path):
    assert run(f"export const otp = {FLOOR};\n", path)
