from fastapi import APIRouter, Depends, HTTPException

from ..guard.identity import Researcher, field_user
from ..guard.stamps import require_stamp
from ..records import Loan, LoanIn, archive

router = APIRouter(prefix="/loans", tags=["loans"])


def _own_loan(loan_id: int, user: Researcher) -> Loan:
    loan = archive.loans.get(loan_id)
    if loan is None or loan.borrower_uid != user.uid:
        raise HTTPException(404, "no such loan")
    return loan


@router.post("", status_code=201)
async def ask_for_loan(body: LoanIn, user: Researcher = Depends(field_user)):
    if body.core_id not in archive.cores:
        raise HTTPException(404, "no such core")
    loan = Loan(id=archive.next_key(archive.loans), borrower_uid=user.uid, **body.model_dump())
    archive.loans[loan.id] = loan
    return loan


@router.get("")
async def my_loans(user: Researcher = Depends(field_user)):
    return [loan for loan in archive.loans.values() if loan.borrower_uid == user.uid]


@router.get("/{loan_id}")
async def loan_detail(loan_id: int, user: Researcher = Depends(field_user)):
    return _own_loan(loan_id, user)


@router.post("/{loan_id}/approve", dependencies=[Depends(require_stamp)])
async def approve_loan(loan_id: int):
    loan = archive.loans.get(loan_id)
    if loan is None:
        raise HTTPException(404, "no such loan")
    loan.approved = True
    return loan


@router.delete("/{loan_id}", status_code=204)
async def withdraw(loan_id: int, user: Researcher = Depends(field_user)):
    loan = _own_loan(loan_id, user)
    if loan.approved:
        raise HTTPException(409, "already approved")
    del archive.loans[loan.id]
