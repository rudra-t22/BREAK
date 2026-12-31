"""Which parts of an app can BREAK not judge? "Nothing found" must never hide that.

BREAK reads JavaScript, TypeScript, SQL, Prisma and Firebase rules, and knows Next.js, Vite,
TanStack Start, Express, Hono, Fastify, Supabase, Firebase and Stripe. Python, Vue, Svelte and
Astro it reads only partly. For the other languages and packages listed here and in languages.py,
a scan is incomplete: it says so, and with nothing found it ends with exit code 2. BREAK can
miss a language or package that is in neither list.
"""

from __future__ import annotations

import json
from pathlib import PurePosixPath

from breaksec.models import Repo
from breaksec.safety import CODE_SUFFIXES, GENERATED_DIRS, is_test_code, printable_name

MAIN_SUFFIXES = CODE_SUFFIXES | {".sql", ".prisma", ".rules", ".html"}
# Languages in which BREAK looks for some mistakes only: what it does there
PARTLY_READ = {
    "Python": "looks for common mistakes in Flask, FastAPI, Django and Streamlit. In HTML "
    "templates it only looks for the word `safe`, and it misses mistakes that are spread over "
    "several functions",
    "Vue": "reads the script of each page, but knows little about this framework",
    "Svelte": "reads the script of each page, but knows little about this framework",
    "Astro": "reads the script of each page, but knows little about this framework",
}

# npm package -> what BREAK doesn't know about it
_FIREBASE = (
    "Firebase: its security rules decide who may read and change your data, and there is no rules "
    "file in this folder. Look at them in the Firebase console"
)
_SERVER = (
    "{}: BREAK finds only some mistakes in its routes, because it doesn't know this framework well"
)
_DATABASE = (
    "{}: BREAK finds only some mistakes in code that uses it, so check yourself who may read and "
    "change your data"
)
PACKAGES = {
    "firebase": _FIREBASE,
    "firebase-admin": _FIREBASE,
    "koa": _SERVER.format("Koa"),
    "@trpc/server": _SERVER.format("tRPC"),
    "@apollo/server": _SERVER.format("Apollo (GraphQL)"),
    "@hapi/hapi": _SERVER.format("hapi"),
    "elysia": _SERVER.format("Elysia"),
    "sequelize": _DATABASE.format("Sequelize"),
    "typeorm": _DATABASE.format("TypeORM"),
    "@nestjs/core": _SERVER.format("NestJS"),
    "@remix-run/react": _SERVER.format("Remix"),
    "mongoose": _DATABASE.format("MongoDB"),
    "mongodb": _DATABASE.format("MongoDB"),
    "convex": _DATABASE.format("Convex"),
    "appwrite": _DATABASE.format("Appwrite"),
    "pocketbase": _DATABASE.format("PocketBase"),
}
# A few helper scripts in another language don't make a scan incomplete.
SMALL_SHARE = 0.1


def not_covered(repo: Repo) -> list[str]:
    """One warning for each part of the app that BREAK can't judge."""
    skipped = _skipped(repo)
    main = sum(PurePosixPath(path).suffix.lower() in MAIN_SUFFIXES for path in repo.files)
    if not main and not repo.languages:
        empty = "NOT CHECKED: there is no code here that BREAK can read. Is this the right folder?"
        return [empty, *skipped]
    total = main + sum(repo.languages.values())
    warnings = []
    for language, count in sorted(repo.languages.items()):
        if count / total < SMALL_SHARE and language not in repo.language_apps:
            continue
        if language in PARTLY_READ:
            warnings.append(f"ONLY PARTLY CHECKED: {language}: BREAK {PARTLY_READ[language]}")
        else:
            warnings.append(
                f"NOT CHECKED: {count} {language} file(s). BREAK can't read {language}, so it "
                "knows nothing about that part of your app"
            )
    packages, unreadable = _packages(repo)
    reasons = {PACKAGES[name] for name in packages if name in PACKAGES}
    if any(path.endswith((".rules", "database.rules.json")) for path in repo.files):
        reasons.discard(_FIREBASE)  # threat 14 judges that file
    if unreadable:
        reasons.add(_unreadable(unreadable))
    return warnings + [f"ONLY PARTLY CHECKED: {reason}" for reason in sorted(reasons)] + skipped


def _skipped(repo: Repo) -> list[str]:
    """Folders that look like a tool's own, so nothing in them was read."""
    # Not dist/ and the like: those are built from files that BREAK reads, and most apps have one.
    skipped = [p for p in repo.skipped if PurePosixPath(p).name not in GENERATED_DIRS]
    if not skipped:
        return []
    names = ", ".join(map(printable_name, skipped[:3]))
    more = f" and {len(skipped) - 3} more" if len(skipped) > 3 else ""
    return [f"NOT CHECKED: BREAK did not read these folders: {names}{more}"]


def _unreadable(paths: list[str]) -> str:
    """One short line, however many files there are and whatever they are called."""
    names = ", ".join(printable_name(path)[:100] for path in sorted(paths)[:3])
    more = f" and {len(paths) - 3} more" if len(paths) > 3 else ""
    return (
        f"BREAK could not read package.json ({names}{more}), so it does not know which packages "
        "are used there. Is it valid JSON?"
    )


def _packages(repo: Repo) -> tuple[set[str], list[str]]:
    """The npm packages that the app needs to run, and the package.json files that could not
    be read. Tools for developers don't count."""
    names: set[str] = set()
    unreadable = []
    for path, text in repo.files.items():
        if PurePosixPath(path).name != "package.json":
            continue
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            if not is_test_code(path):  # tests often have broken files on purpose
                unreadable.append(path)
            continue
        dependencies = data.get("dependencies")
        if isinstance(dependencies, dict):
            names |= dependencies.keys()
    return names, unreadable
