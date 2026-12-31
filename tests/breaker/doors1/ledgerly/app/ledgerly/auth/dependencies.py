import hmac
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from ledgerly.auth.permissions import OWNER_ROLES, WRITER_ROLES
from ledgerly.auth.verifier import Auth0Verifier, Principal, TokenError
from ledgerly.config import Settings, get_settings
from ledgerly.db import get_db
from ledgerly.models import Membership

bearer = HTTPBearer(auto_error=False)


def get_verifier(settings: Annotated[Settings, Depends(get_settings)]) -> Auth0Verifier:
    return Auth0Verifier(settings)


def current_user(
    creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    verifier: Annotated[Auth0Verifier, Depends(get_verifier)],
) -> Principal:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing token")
    try:
        return verifier.verify(creds.credentials)
    except TokenError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Bad token")


CurrentUser = Annotated[Principal, Depends(current_user)]
DbSession = Annotated[Session, Depends(get_db)]


def require_permission(*needed: str):
    def checker(user: CurrentUser) -> Principal:
        if not set(needed) <= user.permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing permission")
        return user

    return checker


def org_member(org_id: int, user: CurrentUser, db: DbSession) -> Membership:
    row = db.scalar(
        select(Membership).where(Membership.org_id == org_id, Membership.user_sub == user.sub)
    )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organisation not found")
    return row


Member = Annotated[Membership, Depends(org_member)]


def org_writer(member: Member) -> Membership:
    if member.role not in WRITER_ROLES:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Read only")
    return member


def org_owner(member: Member) -> Membership:
    if member.role not in OWNER_ROLES:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Owners only")
    return member


Writer = Annotated[Membership, Depends(org_writer)]
Owner = Annotated[Membership, Depends(org_owner)]


def sync_client(
    settings: Annotated[Settings, Depends(get_settings)],
    x_api_key: Annotated[str | None, Header()] = None,
) -> str:
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.sync_api_key):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown client")
    return "sync"
