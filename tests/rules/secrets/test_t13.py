"""What the case folders cannot show: the ignore logic against real Git, and line endings."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from breaksec.checks.secrets.env_files import NOT_IGNORED, TRACKED, check, holds_secret, is_ignored
from breaksec.fixers.secrets.env_gitignore import fix
from breaksec.models import Repo

SECRET = "API_KEY=fake-value-for-tests\n"  # noqa: S105
PATHS = [".env", ".env.local", ".env.example", "web/.env", "web/app/.env.production", "#x", "a b "]
GITIGNORES = [
    {".gitignore": text}
    for text in [
        "",
        ".env",
        "# .env\n",
        "#x",
        "\\#x",
        ".env*\n!.env.example\n",
        "!.env\n.env\n",
        ".env\n!.env\n",
        "/.env\n",
        "web/.env\n",
        "web/\n!web/.env\n",
        "web/*\n!web/.env\n",
        "/web/app\n",
        ".env/\n",
        "*.local\r\n.env\r\n",
        ".env   \n",
        "a b \n",
        "a b\\ \n",
        " .env\n",
        "\ufeff.env\n",
        "*\n!.env.example\n",
        "**/.env\n",
        "**/app/**\n",
        "web/**\n",
        "web/**/.env.production\n",
        "web/**/**/.env\n",
        "**\n",
        "/**\n",
        "/\n!\n",
        ".en?\n",
        ".en[u-w]\n",
        ".en[^v]\n",
        ".en[!a]\n",
        "\\.env\n",
        ".env.\\*\n",
        "app/.env.production\n",
    ]
] + [
    {".gitignore": ".env\n", "web/.gitignore": "!.env\n"},
    {".gitignore": "!.env\n", "web/.gitignore": ".env*\n"},
    {"web/.gitignore": "/.env\napp/*\n"},
    {".gitignore": "web/\n", "web/.gitignore": "!.env\n"},
]


@pytest.mark.parametrize("files", GITIGNORES, ids=repr)
def test_is_ignored_agrees_with_git(files, tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # The developer's own global ignore file must not change the result.
    env |= {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    git = [shutil.which("git"), "-C", str(tmp_path), "-c", "core.ignorecase=false"]
    subprocess.run([*git, "init", "-q"], env=env, check=True)
    (tmp_path / "web/app").mkdir(parents=True)
    for path, text in files.items():
        (tmp_path / path).write_bytes(text.encode())
    asked = "\0".join(PATHS).encode()
    out = subprocess.run(
        [*git, "check-ignore", "-z", "--stdin"], input=asked, env=env, capture_output=True
    )
    assert out.returncode in (0, 1), out.stderr
    assert [p for p in PATHS if is_ignored(files, p)] == out.stdout.decode().split("\0")[:-1]


def rules(files, tracked):
    return [f.rule_id for f in check(Repo(Path(), files, tracked))]


def test_does_not_guess_what_git_tracks():
    assert rules({".env": SECRET, ".gitignore": ".env"}, None) == []


def test_reports_a_tracked_file_it_could_not_read():
    assert rules({}, frozenset({".env", ".env.example"})) == [TRACKED]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (SECRET, True),
        ("\ufeffexport A = 'fake'\r\n", True),
        ("# A=fake\nA=\nB=''\nC= # note\n", False),
        ("NEXT_PUBLIC_URL=https://example.com\n", False),
        ("NEXT_PUBLIC_STRIPE_SECRET_KEY=fake\n", True),
    ],
)
def test_holds_secret(text, expected):
    assert holds_secret(text) is expected


def fixed(files, tracked=frozenset()):
    repo = Repo(Path(), files, tracked)
    [finding] = [f for f in check(repo) if f.rule_id == NOT_IGNORED]
    result = fix(repo, finding)
    return result and result.new_text


def test_fix_keeps_windows_line_endings_and_adds_a_missing_last_one():
    assert fixed({".env": SECRET, ".gitignore": "a\r\nb"}) == (
        "a\r\nb\r\n\r\n# Env files hold secrets\r\n.env\r\n.env.*\r\n!.env.example\r\n"
    )


def test_fix_leaves_a_template_ignored_if_it_was():
    text = fixed({".env": SECRET, ".gitignore": ".env.example\n"})
    assert "!.env.example" not in text


def test_no_fix_if_a_template_name_cannot_be_written_safely():
    assert fixed({".env": SECRET, ".env.x\n*\n.example": ""}) is None


def test_no_fix_if_the_gitignore_could_not_be_read():
    assert fixed({".env": SECRET}, frozenset({".gitignore"})) is None
