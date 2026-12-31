import hmac
from datetime import date

from fastapi import APIRouter, Depends, Header, HTTPException

from ..core.config import get_config
from ..core.repo import repo
from .seat import seated_gardener

router = APIRouter()


@router.get("/catalogue")
def catalogue(q: str = ""):
    wanted = q.lower()
    names = {(lot.species, lot.variety) for lot in repo.lots.values()}
    return sorted(
        [{"species": s, "variety": v} for s, v in names if wanted in f"{s} {v}".lower()],
        key=lambda row: row["species"],
    )


@router.get("/loans/mine")
def my_loans(me: str = Depends(seated_gardener)):
    return repo.loans_of(me)


@router.post("/loans/{loan_id}/return")
def return_loan(loan_id: str, me: str = Depends(seated_gardener)):
    loan = repo.loans.get(loan_id)
    if loan is None or loan.person_id != me:
        raise HTTPException(404, "no such loan")
    loan.returned_on = date.today()
    return loan


@router.get("/germination/{lot_id}")
def germination(lot_id: str):
    lot = repo.lots.get(lot_id)
    if lot is None:
        raise HTTPException(404, "no such lot")
    return {"collective": lot.collective_id, "grams": lot.grams, "trials": lot.germination}


@router.post("/maintenance/purge-expired")
def purge_expired(x_purge_key: str = Header("")):
    if not hmac.compare_digest(x_purge_key, get_config().purge_key):
        raise HTTPException(403, "wrong key")
    return {"removed": repo.drop_old_invites()}
