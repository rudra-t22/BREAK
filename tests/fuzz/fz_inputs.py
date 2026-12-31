"""Make the inputs. Everything follows from a seed and a number, so both versions get the same.

Nothing generated is ever run. The "mistakes" in it are ordinary insecure or broken code.
"""

from __future__ import annotations

import random

SEED = 2026

PACKAGE = '{"dependencies": {"next": "16.0.0", "react": "19.0.0", "express": "5.0.0"}}\n'
BASE = {
    "package.json": PACKAGE,
    ".gitignore": "node_modules/\n.env\n",
    ".env": "API_SECRET=FZSECRET\n",
    ".env.example": "API_SECRET=\n",
    "firebase.json": '{"firestore": {"rules": "firestore.rules"}}\n',
    "database.rules.json": '{"rules": {".read": true, ".write": "auth != null"}}\n',
    "firestore.rules": "rules_version = '2';\nservice cloud.firestore {\n"
    "  match /databases/{database}/documents {\n    match /{document=**} {\n"
    "      allow read, write: if true;\n    }\n  }\n}\n",
    "supabase/migrations/1.sql": "create table public.notes (id int, owner uuid);\n",
    "app.py": "from flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
    '@app.route("/admin")\ndef admin():\n    return "all users"\n',
    "app/api/admin/route.ts": "export async function GET() {\n"
    "  return Response.json(await db.user.findMany());\n}\n",
}

KINDS = {
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"),
    "pages": (".vue", ".svelte", ".astro", ".html"),
    "python": (".py",),
    "sql": (".sql", ".prisma"),
    "rules": (".rules", "database.rules.json"),
    "json": ("package.json", "firebase.json"),
    "env": (".env", ".env.local", ".env.example", ".env.production"),
    "gitignore": (".gitignore",),
}

TOKENS = [
    "'",
    '"',
    "`",
    "``",
    "'''",
    '"""',
    "/",
    "//",
    "/*",
    "*/",
    "#",
    "--",
    "$$",
    "$x$",
    "${",
    "{",
    "}",
    "(",
    ")",
    "[",
    "]",
    "<",
    ">",
    "</",
    "/>",
    "=>",
    "=",
    ":",
    ";",
    ",",
    ".",
    "\\",
    "\n",
    "\r",
    "\r\n",
    "\t",
    " ",
    "\x00",
    "\x0c",
    "\x1b[2J",
    "\x07",
    "/[\"'`]/g",
    "/\\//",
    "a/b/c",
    "// '\"`\n",
    "/* ` */",
    "<!-- ' -->",
    '"use client";\n',
    '"use server";\n',
    "export default ",
    "export ",
    "async ",
    "await ",
    "function ",
    "return ",
    "const ",
    "import ",
    " from ",
    "require(",
    "class ",
    "new ",
    "def ",
    "lambda ",
    "@",
    "if ",
    "else:",
    "try:",
    "except:",
    "f'{",
    "r'",
    "b'",
    "app.get('/admin', ",
    "@app.route('/admin')\n",
    "path('admin/', ",
    "dangerouslySetInnerHTML",
    ".innerHTML = ",
    "Math.random()",
    "Math.floor(",
    "eval",
    "process.env.",
    "os.environ[",
    "create table ",
    "create policy ",
    "enable row level security",
    "security definer ",
    "allow read: if ",
    "match /",
    "true",
    "false",
    "null",
    "None",
    "True",
    "!",
    "**/",
    "*",
    "NEXT_PUBLIC_",
    "VITE_",
    "API_KEY=",
    "FZSECRET",
    "getServerSession",
    "auth()",
    "role",
]
BYTES = [b"\xef\xbb\xbf", b"\xff\xfe", b"\xff", b"\xc0\x80", b"\xed\xa0\x80"]
UNICODE = ["\u2028", "\u2029", "\u202e", "\u200b", "\ufeff", "\U0001f600", "\u00e9", "\u0085"]


def rng(*parts: object) -> random.Random:
    # A text seed gives the same numbers in every run, whatever Python's hash seed is.
    return random.Random(":".join(map(str, (SEED, *parts))))  # noqa: S311


def mutate(data: str, r: random.Random) -> str:
    """Change the bytes of one file (written as latin-1 text) in one random way."""
    size = len(data)
    a, b = sorted((r.randrange(size + 1), r.randrange(size + 1)))
    b = min(b, a + r.choice([1, 5, 40, 400, 4000]))
    piece = data[a:b]
    token = r.choice(TOKENS)
    how = r.choice(
        [
            "delete", "repeat", "swap", "cut", "insert", "insert", "insert", "long", "nest",
            "many", "bytes", "unicode", "encoding", "lines", "linecopy",
        ]
    )  # fmt: skip
    if how == "delete":
        out = data[:a] + data[b:]
    elif how == "repeat":
        out = data[:a] + piece * r.choice([2, 3, 20, 200]) + data[b:]
    elif how == "swap":
        c = r.randrange(size + 1)
        other = data[c : c + len(piece)]
        out = data[:a] + other + data[b : max(b, c)] + piece + data[max(b, c) + len(other) :]
    elif how == "cut":
        out = data[:a]
    elif how == "insert":
        out = data[:a] + token + data[a:]
    elif how == "long":
        out = data[:a] + r.choice(["a", "A_", "9", " ", "x."]) * r.choice([300, 5_000]) + data[a:]
    elif how == "nest":
        opening, closing = r.choice(["()", "[]", "{}", "<>"])
        depth = r.choice([30, 200, 1_100, 5_000])
        out = data[:a] + opening * depth + piece + closing * depth * r.randrange(2) + data[b:]
    elif how == "many":
        out = data[:a] + (token + r.choice(["", " ", "x", "\n"])) * r.choice([50, 2_000]) + data[a:]
    elif how == "bytes":
        out = data[:a] + r.choice(BYTES).decode("latin-1") + data[a:]
    elif how == "unicode":
        out = data[:a] + r.choice(UNICODE).encode().decode("latin-1") + data[a:]
    elif how == "encoding":
        text = data.encode("latin-1").decode("utf-8", "replace")
        coding = r.choice(["utf-16", "utf-8-sig", "latin-1", "cp1252"])
        out = text.encode(coding, "replace").decode("latin-1")
    elif how == "lines":
        ending = r.choice(["\r\n", "\r", "\n\r", "\n\n"])
        out = data.replace("\r\n", "\n").replace("\n", ending)
    else:
        lines = data.split("\n")
        i, j = r.randrange(len(lines)), r.randrange(len(lines))
        lines.insert(j, lines[i])
        out = "\n".join(lines)
    return out[:150_000]


def is_kind(path: str, kind: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    if kind in {"json", "env", "gitignore"}:
        return name in KINDS[kind]
    return name.endswith(KINDS[kind])


def pools(repos: list[dict[str, str]]) -> dict[str, list[dict[str, str]]]:
    all_repos = [BASE, *repos]
    return {
        kind: [repo for repo in all_repos if any(is_kind(p, kind) for p in repo)] or [BASE]
        for kind in KINDS
    }


def reader_input(pool: list[dict[str, str]], kind: str, number: int) -> dict[str, str]:
    """A small repo in which one file of this kind is broken."""
    r = rng("reader", kind, number)
    repo = r.choice(pool)
    if r.random() < 0.3:
        repo = {**BASE, **repo}
    paths = [p for p in repo if is_kind(p, kind)] or [next(p for p in BASE if is_kind(p, kind))]
    path = r.choice(paths)
    text = repo.get(path, BASE.get(path, ""))
    for _ in range(r.choice([1, 1, 2, 3, 6])):
        text = mutate(text, r)
    if kind == "javascript" and r.random() < 0.05:
        repo = {**repo, "package.json": PACKAGE}
    return {**repo, path: text}


# Growth: one short unit, many times, inside a file of each type. (path, before, after)
FRAMES = {
    "ts": ("app/api/x/route.ts", "export async function POST(req) {\n", "\n}\n"),
    "tsx": (
        "app/page.tsx",
        "export default function P({ user }) {\n  return <div>",
        "</div>;\n}\n",
    ),
    "py": ("app.py", "from flask import Flask, request\napp = Flask(__name__)\n", "\n"),
    "sql": ("supabase/migrations/1.sql", "create table public.t (id int);\n", "\n"),
    "rules": ("firestore.rules", "service cloud.firestore {\n", "\n}\n"),
    "json": ("package.json", '{"dependencies": {"next": "1"}, "x": "', '"}\n'),
    "env": (".env", "API_SECRET=", "\n"),
    "gitignore": (".gitignore", "", "\n"),
    "vue": ("src/App.vue", "<template></template>\n", "\n"),
}
UNITS = {
    "ts": [
        "(",
        "[",
        "{",
        "a.",
        "a,",
        "a + ",
        "'",
        '"',
        "`",
        "${",
        "/",
        "/*",
        "//",
        "a(",
        "{a:",
        "if(a){",
        "x=",
        "const x = y;\n",
        "import a from 'b';\n",
        "app.get('/a', f);\n",
        "router.use(f);\n",
        "await db.user.findMany();\n",
        "export const a = 1;\n",
        " ",
        "Math.floor(",
        ".eq('id', id)",
        "function f(){}\n",
        "\\'",
        "<a ",
        "=>",
        "?.",
        "async ",
    ],
    "tsx": ["<p>", "<a x={", "{user.name}", "<a b='c' ", "dangerouslySetInnerHTML={{", "< ", "/>"],
    "py": [
        "(",
        "[",
        "a.",
        "a + ",
        "'",
        '"',
        "#",
        "x = x\n",
        "def f():\n    pass\n",
        "import a\n",
        "@app.route('/a')\ndef a():\n    return 1\n",
        "if a:\n    pass\n",
        "    ",
        "\\\n",
        "path('a', v), ",
        "request.args.get('a'), ",
        "f(x)\n",
        "class A: pass\n",
    ],
    "sql": [
        "(",
        "'",
        '"',
        "$$",
        "--",
        "/*",
        ";",
        "a, ",
        "create table a(id int);\n",
        "create policy p on t using (true);\n",
        "alter table t enable row level security;\n",
        "create function f() returns int as $$ select 1 $$;\n",
        "grant all on t to anon;\n",
        "drop policy p on t;\n",
        "create view v as select 1;\n",
        "using (",
        "\n",
    ],
    "rules": [
        "match /a {",
        "allow read: if ",
        "(",
        "'",
        "//",
        "/*",
        "a && ",
        "function f() {",
        "allow read;\n",
        "{a}/",
        "  ",
    ],
    "json": ['\\"', "a", " ", "{", "["],
    "env": ["a", " ", '"', "'", "=", "#", "\\", "\nA=1", "\nexport A=b"],
    "gitignore": ["a\n", "!a\n", "*", "**/", "[", "\\", "a/", " ", "?", "#"],
    "vue": ["<script>", "</script>", "<script ", "<", "---\n", "<script></script>\n"],
}
GROWTH_SIZES = (90_000, 180_000)


def growth() -> list[dict]:
    shapes = []
    for frame, units in UNITS.items():
        path, prefix, suffix = FRAMES[frame]
        for unit in units:
            shapes.append(
                {
                    "path": path,
                    "prefix": prefix,
                    "unit": unit,
                    "suffix": suffix,
                    "files": {"package.json": PACKAGE} if path != "package.json" else {},
                    "sizes": GROWTH_SIZES,
                }
            )
    return shapes


ODD_NAMES = [
    "a b.ts", "-x.ts", "--help.py", "\u202ecod.ts", "a\u200bb.py", "caf\u00e9.ts", "[id].ts",
    "(group).tsx", "{x}.js", "a'b.py", "a;b&c.sql", "%s.env", "x" * 120 + ".ts", "a  b   c.ts",
    "\u2028a.py", "\u3164.ts", "nul.ts.txt.ts", ".env.\u202e", "$(x).py", "#.py", "!x.env",
    "\ufeffa.ts", "\U0001f600.ts", "a.TS", "A.PY", "a..ts", "x\xa0y.sql",
]  # fmt: skip

WORDS = [
    "scan", "prompt", "doors", "fix", "dismiss", "restore", "dismissed", "move-project",
    "--format", "json", "text", "xml", "--all", "--details", "--changed", "--plain",
    "--patch-out", "--reason", "--version", "--help", "-h", "--", "-", ".", "..", "", " ",
    "missing", "app.py", "out.patch", ".env", "0", "abc123", "123456", "--forma", "--det",
    "a" * 300, "sub/dir", "con", "*", "--reason=FZSECRET", "x" * 5_000, "\u202e",
]  # fmt: skip


def arguments(number: int) -> dict:
    """A repo without code (so no Semgrep is needed) and one to three random command lines."""
    r = rng("arguments", number)
    files = {k: BASE[k] for k in (".env", "package.json", "firestore.rules")}
    commands = []
    for _ in range(r.choice([1, 1, 2, 3])):
        argv = [r.choice(WORDS[:8])] if r.random() < 0.85 else []
        argv += [r.choice(WORDS) for _ in range(r.choice([0, 1, 1, 2, 3, 4]))]
        # --patch-out writes a file; keep it inside the folder of this input.
        if "--patch-out" in argv:
            argv.insert(argv.index("--patch-out") + 1, r.choice(["out.patch", ".env", ".", "a/b"]))
        commands.append(argv)
    return {"files": files, "commands": commands, "stdin": r.choice(["", "y\n" * 5, "n\n", "\x00"])}


def damaged(number: int) -> dict:
    """Change BREAK's saved data, then use it."""
    r = rng("damaged", number)
    damage = []
    for _ in range(r.choice([1, 1, 2])):
        name = r.choice(["dismissals.dat", "key", "scan-*.dat", "editing"])
        how = r.choice(["replace", "cut", "insert", "append", "flip", "folder", "delete", "huge"])
        payload = r.choice(
            ["", "x", "\x00" * 40, "[" * 5_000, '{"a":1}', "0" * 64 + "\n{}", "\xff" * 32, "\n"]
        )
        damage.append((name, how, payload))
    commands = [
        r.choice(
            [
                ["scan"],
                ["scan", "--changed"],
                ["dismissed"],
                ["restore", "abc"],
                ["prompt"],
                ["dismiss", "abc"],
                ["scan", "--format", "json"],
                ["move-project", ".", "."],
            ]
        )  # fmt: skip
        for _ in range(r.choice([1, 2]))
    ]
    files = {".env": BASE[".env"], "firestore.rules": BASE["firestore.rules"]}
    return {"files": files, "damage": damage, "commands": commands}


def odd_names(number: int) -> dict[str, str]:
    r = rng("names", number)
    files = {"package.json": PACKAGE}
    bodies = {
        ".py": BASE["app.py"],
        ".ts": BASE["app/api/admin/route.ts"],
        ".env": BASE[".env"],
        ".sql": BASE["supabase/migrations/1.sql"],
    }
    for _ in range(r.choice([1, 2, 4])):
        name = r.choice(ODD_NAMES)
        folder = r.choice(["", "app/api/admin/", "\u202e/", "a b/", "lib/"])
        suffix = next((s for s in bodies if s in name.lower()), ".env")
        files[folder + name] = bodies[suffix]
    return files


def fix_input(number: int) -> dict[str, str]:
    """A small Next.js app with the mistakes that BREAK can fix, written in many ways."""
    r = rng("fix", number)
    value = r.choice(
        ["user.name", "user.email", "username", "profile?.displayName", "users[0]!.email",
         "post.author.firstName", "user.bio", "nickname", "email"]
    )  # fmt: skip
    tag = r.choice(["p", "div", "span", "li", "td", "script", "a", "h1"])
    extra = r.choice(
        ["", ' className="x"', " className='a b'", ' title="<b>"', " key={user.id}",
         ' data-x={"}"}', " onClick={() => go('/x')}", ' aria-label="/* a */"', ' id="<p x"',
         " style={{ color: 'red' }}", ' className="prose"', " hidden"]
    )  # fmt: skip
    closing = r.choice([" />", f"></{tag}>", f">\n      </{tag}>", "></div>"])
    low, span = r.choice([0, 100000, 1]), r.choice([899999, 900000, 9e5, "900_000", 1000000])
    code = r.choice(
        [
            f"Math.floor({low} + Math.random() * {span})",
            f"Math.floor(Math.random() * {span}) + {low}",
            f"Math.floor(Math.random() * {span} + {low})",
            f"Math.floor(Math.random() * ({low + 900000} - {low} + 1) + {low})",
            f"Math.floor(\n    {low} + Math.random() * {span}\n  )",
        ]
    )
    above = r.choice(
        ["", "// a note\n", "/* ' \" ` */\n", '"use server";\n', "#!/usr/bin/env node\n",
         "// @ts-check\n", "const q = /[\"'`]/g;\n", "// eslint-disable-next-line\n",
         "'use strict';\n"]
    )  # fmt: skip
    imports = r.choice(
        ["", 'import { x } from "y";\n', 'import { randomInt } from "node:crypto";\n',
         'import { randomUUID } from "crypto";\n', '// import { randomInt } from "crypto";\n',
         'import crypto from "node:crypto";\n']
    )  # fmt: skip
    note = r.choice(["", "  // <p x\n", '  const s = "<div ";\n', "  const re = /<a/;\n"])
    files = {
        "package.json": PACKAGE,
        "app/api/login/route.ts": f"{above}{imports}export async function POST(req) {{\n"
        f"  const code = {code};\n  await db.loginCode.create({{ data: {{ code }} }});\n"
        "  return Response.json({ ok: true });\n}\n",
        "app/profile/page.tsx": f"{imports}export default async function P({{ params }}) {{\n"
        f"  const user = await db.user.findUnique();\n{note}"
        f"  return <{tag}{extra} dangerouslySetInnerHTML={{{{ __html: {value} }}}}{closing};\n}}\n",
        "lib/dom.js": f"export function show(el, user) {{\n{note}"
        f"  el.innerHTML = {value}{r.choice([';', '', ' ;', ';;'])}\n}}\n",
        ".env": "API_SECRET=FZSECRET\n",
    }
    ignore = r.choice(
        [None, "", "node_modules/", "node_modules\n", "!.env\n", "*.log\n!.env*\n", ".env.local\n",
         "# x\r\n", "\ufeffdist\n", "dist\\ \n", "/.env.example\n", "*\n!.gitignore\n", "[\n"]
    )  # fmt: skip
    if ignore is not None:
        files[".gitignore"] = ignore.encode().decode("latin-1")
    for extra_env in r.sample([".env.local", ".env.example", "prod.env", ".env-old", "a/.env"], 2):
        files[extra_env] = "API_SECRET=FZSECRET\n"
    ending = r.choice(["\n", "\r\n", "mixed", "no-final"])
    bom = r.random() < 0.15
    for path, text in files.items():
        if path.endswith((".ts", ".tsx", ".js", ".env")):
            if ending == "\r\n":
                text = text.replace("\n", "\r\n")
            elif ending == "mixed":
                text = text.replace("\n", "\r\n", 2)
            elif ending == "no-final":
                text = text.rstrip("\n")
            files[path] = ("\xef\xbb\xbf" if bom and not path.endswith(".env") else "") + text
    return files
