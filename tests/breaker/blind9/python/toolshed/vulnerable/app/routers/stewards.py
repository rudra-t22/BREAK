from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_session
from app.models import Loan, Member, Tool
from app.schemas import ToolIn
from app.security import current_member, require_steward

router = APIRouter(prefix="/stewards", tags=["stewards"])


@router.get("/overdue")
def open_loans(member: Member = Depends(current_member), session: Session = Depends(get_session)):
    query = (
        select(Loan, Member)
        .join(Member, Member.id == Loan.member_id)
        .where(Loan.returned_at.is_(None))
        .order_by(Loan.opened_at)
    )
    return [
        {"loan": loan.id, "email": who.email, "name": who.display_name, "since": loan.opened_at}
        for loan, who in session.execute(query)
    ]


@router.post("/tools", status_code=201, dependencies=[Depends(require_steward)])
def add_tool(body: ToolIn, session: Session = Depends(get_session)):
    tool = Tool(label=body.label, shelf=body.shelf, in_stock=body.in_stock)
    session.add(tool)
    session.commit()
    return {"id": tool.id}


@router.delete("/tools/{tool_id}", dependencies=[Depends(require_steward)])
def retire_tool(tool_id: int, session: Session = Depends(get_session)):
    tool = session.get(Tool, tool_id)
    if tool is None:
        raise HTTPException(404, "No such tool")
    tool.retired = True
    session.commit()
    return {"retired": tool.id}
