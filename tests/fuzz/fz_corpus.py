"""The seed files: example apps from one fixed commit of this repository.

They come from Git history, not from the working folder. So the inputs stay the same when the
tests or the version under test change.
"""

from __future__ import annotations

import io
import shutil
import subprocess
import tarfile
from pathlib import Path

COMMIT = "33154b4"
ROOT = Path(__file__).parents[2]
SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".sql", ".prisma", ".rules")
SUFFIXES += (".vue", ".svelte", ".astro", ".html", ".json", ".env", ".gitignore")


def unpack(sandbox: Path) -> Path:
    git = shutil.which("git")
    archive = subprocess.run(  # noqa: S603 - our own repository, a fixed commit
        [git, "-C", str(ROOT), "archive", COMMIT, "tests/breaker", "tests/rules", "demo"],
        check=True,
        capture_output=True,
    ).stdout
    target = sandbox / "corpus"
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(target, filter="data")
    return target


def read_repo(folder: Path) -> dict[str, str]:
    """path -> bytes, written as latin-1 text so that it fits into JSON."""
    files = {}
    for path in sorted(folder.rglob("*"), key=lambda p: p.relative_to(folder).as_posix()):
        name = path.name.lower()
        wanted = name.endswith(SUFFIXES) or name.startswith(".env")
        if path.is_file() and wanted and path.stat().st_size < 60_000:
            if "node_modules" not in path.parts and name != "package-lock.json":
                files[path.relative_to(folder).as_posix()] = path.read_bytes().decode("latin-1")
    return files


def cases(corpus: Path) -> list[dict]:
    """Every case with an expected.txt: its vulnerable app, what is expected, what Git tracks."""
    found = []
    tests = corpus / "tests"
    for expected in sorted(tests.rglob("expected.txt"), key=lambda p: p.as_posix()):
        folder = expected.parent
        untracked = folder / "untracked.txt"
        skip = set(untracked.read_text("utf-8").split()) if untracked.exists() else set()
        files = read_repo(folder / "vulnerable")
        found.append(
            {
                "id": folder.relative_to(tests).as_posix(),
                "files": files,
                "safe": read_repo(folder / "safe"),
                "tracked": [p for p in files if f"vulnerable/{p}" not in skip],
                "expected": [x for x in expected.read_text("utf-8").splitlines() if x.strip()],
            }
        )
    return found
