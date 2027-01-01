from fastapi import Cookie, Depends, HTTPException
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlmodel import Session

from core.config import SESSION_SECRET
from core.database import db_session
from core.tables import Account

signer = URLSafeTimedSerializer(SESSION_SECRET, salt="mealcoach-session")
ONE_WEEK = 7 * 24 * 3600


def issue_cookie(response, account: Account):
    response.set_cookie(
        "mc_session", signer.dumps(account.id), max_age=ONE_WEEK, httponly=True, secure=True, samesite="strict"
    )


def signed_in(mc_session: str = Cookie(default=""), session: Session = Depends(db_session)) -> Account:
    try:
        account_id = signer.loads(mc_session, max_age=ONE_WEEK)
    except BadSignature:
        raise HTTPException(401, "Sign in first")
    account = session.get(Account, account_id)
    if account is None:
        raise HTTPException(401, "Sign in first")
    return account


def staff_only(account: Account = Depends(signed_in)) -> Account:
    if not account.staff:
        raise HTTPException(403, "Staff only")
    return account
