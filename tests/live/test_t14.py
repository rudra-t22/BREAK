"""Show threat 14 on a real local database: the attack works, then the fix stops it.

Needs Docker Desktop to be running, and the two images below. Not part of the normal tests:
    .venv/Scripts/python -m pytest tests/live

It runs only our own demo code, on this computer. Everything it starts is removed again.
"""

import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from breaksec.engine import scan
from breaksec.safety import load_repo

DEMO = Path(__file__).parents[2] / "demo"
# The versions built into Supabase CLI 3.8.0, pinned by content.
POSTGRES = (
    "supabase/postgres@sha256:407e2a430da86b95e9bd135dc2fab113265a6074d9c64b20e4f098829c98f626"
)
API = "postgrest/postgrest@sha256:ffef8afee67c1496cf617f21720073295ea5cf8809e8b9b9c1adbb58853f68fe"
# In a full Supabase, the login service replaces auth.uid() with this newer version. We don't
# run that service, and the old version doesn't understand the current web API.
AUTH_UID = """
create or replace function auth.uid() returns uuid language sql stable as $$
  select (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')::uuid
$$;
"""
DESKTOP = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/DockerDesktop/resources/bin"
DOCKER = shutil.which("docker") or shutil.which("docker", path=str(DESKTOP))


def docker(*args: str, stdin: str | None = None, check: bool = True) -> str:
    result = subprocess.run(
        [DOCKER, *args], input=stdin, capture_output=True, encoding="utf-8", timeout=120
    )
    assert not check or result.returncode == 0, result.stderr
    return result.stdout.strip()


def wait_for(ready, seconds: int = 90) -> None:
    deadline = time.monotonic() + seconds
    while not ready():
        assert time.monotonic() < deadline, "the database did not start in time"
        time.sleep(1)


@pytest.fixture
def database():
    """Start Postgres and its web API. Yields functions to run SQL and the attack."""
    if DOCKER is None or not docker("info", "--format", "{{.ServerVersion}}", check=False):
        pytest.skip("Docker is not running")
    name = "breaksec-demo-" + secrets.token_hex(4)
    password, jwt_secret = secrets.token_hex(16), secrets.token_hex(32)
    db, api = name + "-db", name + "-api"

    def sql(text: str) -> str:
        command = [
            "psql",
            "-U",
            "supabase_admin",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-qAt",
        ]
        return docker(
            "exec",
            "-i",
            "-e",
            f"PGPASSWORD={password}",
            db,
            *command,
            "-h",
            "127.0.0.1",
            stdin=text,
        )

    try:
        docker("network", "create", name)
        docker(
            "run",
            "-d",
            "--name",
            db,
            "--network",
            name,
            "-e",
            f"POSTGRES_PASSWORD={password}",
            POSTGRES,
        )
        wait_for(lambda: "healthy" == docker("inspect", "-f", "{{.State.Health.Status}}", db))
        sql(f"alter user authenticator with password '{password}';")
        sql(AUTH_UID)
        yield name, sql, jwt_secret, password, api
    finally:
        docker("rm", "-f", "-v", api, db, check=False)
        docker("network", "rm", name, check=False)


def attack(database) -> dict:
    name, _, jwt_secret, password, api = database
    docker("rm", "-f", api, check=False)
    docker(
        *["run", "-d", "--name", api, "--network", name],
        *["-p", "127.0.0.1::3000"],  # reachable from this computer only
        *["-e", f"PGRST_DB_URI=postgres://authenticator:{password}@{name}-db:5432/postgres"],
        *["-e", "PGRST_DB_SCHEMAS=public", "-e", "PGRST_DB_ANON_ROLE=anon"],
        *["-e", f"PGRST_JWT_SECRET={jwt_secret}", API],
    )
    url = "http://" + docker("port", api, "3000").splitlines()[0]
    wait_for(lambda: "Schema cache loaded" in logs(api), 30)
    cmd = [shutil.which("node"), "lib/t14/live-attack.ts", url, jwt_secret]
    result = subprocess.run(cmd, cwd=DEMO, capture_output=True, encoding="utf-8", timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def logs(container: str) -> str:
    result = subprocess.run([DOCKER, "logs", container], capture_output=True, encoding="utf-8")
    return result.stdout + result.stderr


def test_a_stranger_can_read_everything_until_rls_is_on(database):
    sql = database[1]
    migrations = sorted((DEMO / "supabase" / "migrations").glob("*.sql"))
    for file in migrations:
        sql(file.read_text("utf-8"))
    before = attack(database)
    print("before:", before)
    assert before["strangerReads"] == [{"body": "Alice's private note"}]
    assert before["strangerChanges"] == 1
    assert before["aliceCanWriteAsBob"]
    assert before["aliceSees"] == ["hacked"]

    sql("truncate public.notes;")
    sql((DEMO / "lib" / "t14" / "fixed-by-hand.sql").read_text("utf-8"))
    after = attack(database)
    print("after: ", after)
    assert after["strangerReads"] == []
    assert after["strangerChanges"] == 0
    assert not after["aliceCanWriteAsBob"]
    assert after["aliceSees"] == ["Alice's private note"]  # the app still works


def test_break_finds_it_without_a_database():
    found = {(f.rule_id, f.path) for f in scan(load_repo(DEMO)).findings}
    migration = "supabase/migrations/20261226000000_t14_notes.sql"
    # Not "table-without-rls", because fixed-by-hand.sql could have been run by hand.
    assert ("breaksec.t14.rls-only-outside-migrations", migration) in found
