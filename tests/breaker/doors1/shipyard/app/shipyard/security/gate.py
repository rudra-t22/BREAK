from fastapi import HTTPException, Request

from shipyard import config
from shipyard.repo import Account, repo
from shipyard.security.tokens import read_subject

OPEN_PATHS = {
    "/auth/login",
    "/auth/register",
    "/status",
}
OPEN_PREFIXES = ("/badges/", "/hooks/")
RUNNER_PREFIX = "/runner/"


def authenticate(request: Request) -> None:
    path = request.url.path
    if path in OPEN_PATHS or path.startswith(OPEN_PREFIXES):
        return
    if path.startswith(RUNNER_PREFIX):
        if request.headers.get("x-runner-key") not in config.RUNNER_KEYS:
            raise HTTPException(401, "Unknown runner")
        return
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    account_id = read_subject(token) if scheme.lower() == "bearer" else None
    account = repo.accounts.get(account_id) if account_id else None
    if account is None:
        raise HTTPException(401, "Authentication required")
    request.state.account = account


def account_of(request: Request) -> Account:
    return request.state.account
