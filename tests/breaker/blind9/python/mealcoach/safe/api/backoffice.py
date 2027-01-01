from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, func, select

from core.auth import signed_in, staff_only
from core.database import db_session
from core.tables import Account, Recipe

router = APIRouter(prefix="/backoffice")


@router.get("/stats", dependencies=[Depends(staff_only)])
def stats(session: Session = Depends(db_session)):
    return {
        "accounts": session.exec(select(func.count(Account.id))).one(),
        "recipes": session.exec(select(func.count(Recipe.id))).one(),
    }


@router.post("/accounts/{account_id}/plan", dependencies=[Depends(staff_only)])
def set_plan(account_id: int, plan: str, session: Session = Depends(db_session)):
    account = session.get(Account, account_id)
    if account is None or plan not in ("free", "plus"):
        raise HTTPException(400, "Bad request")
    account.plan = plan
    session.add(account)
    session.commit()
    return {"username": account.username, "plan": account.plan}
