from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Loan, Member, Tool
from app.schemas import LoanRequest
from app.security import current_member

router = APIRouter(prefix="/loans", tags=["loans"])


def loan_view(loan: Loan) -> dict:
    return {
        "id": loan.id,
        "tool_id": loan.tool_id,
        "units": loan.units,
        "note": loan.note,
        "opened_at": loan.opened_at,
        "returned_at": loan.returned_at,
    }


@router.get("")
def my_loans(member: Member = Depends(current_member), session: Session = Depends(get_session)):
    query = select(Loan).where(Loan.member_id == member.id).order_by(Loan.opened_at.desc())
    return [loan_view(loan) for loan in session.scalars(query)]


@router.get("/{loan_id}")
def one_loan(loan_id: int, member: Member = Depends(current_member), session: Session = Depends(get_session)):
    loan = session.get(Loan, loan_id)
    if loan is None or loan.member_id != member.id:
        raise HTTPException(404, "No such loan")
    return loan_view(loan)


@router.post("", status_code=201)
def borrow(body: LoanRequest, member: Member = Depends(current_member), session: Session = Depends(get_session)):
    taken = session.execute(
        update(Tool)
        .where(Tool.id == body.tool_id, Tool.retired.is_(False), Tool.in_stock >= body.units)
        .values(in_stock=Tool.in_stock - body.units)
    )
    if taken.rowcount != 1:
        raise HTTPException(409, "Not enough units on the shelf")
    loan = Loan(member_id=member.id, tool_id=body.tool_id, units=body.units, note=body.note)
    session.add(loan)
    session.commit()
    return loan_view(loan)


@router.post("/{loan_id}/return")
def give_back(loan_id: int, member: Member = Depends(current_member), session: Session = Depends(get_session)):
    closed = session.execute(
        update(Loan)
        .where(Loan.id == loan_id, Loan.member_id == member.id, Loan.returned_at.is_(None))
        .values(returned_at=datetime.utcnow())
    )
    if closed.rowcount != 1:
        raise HTTPException(404, "No open loan with that number")
    loan = session.get(Loan, loan_id)
    session.execute(update(Tool).where(Tool.id == loan.tool_id).values(in_stock=Tool.in_stock + loan.units))
    session.commit()
    return loan_view(loan)
