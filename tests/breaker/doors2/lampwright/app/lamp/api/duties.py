from fastapi import APIRouter, Depends, HTTPException

from .. import db, schemas
from ..auth.watch import Signalman, on_watch

router = APIRouter()


@router.post("/faults/{fault_id}/resolve")
async def resolve_fault(
    fault_id: int,
    body: schemas.Resolution,
    claims: dict = Depends(Signalman("faults:resolve")),
):
    fault = db.FAULTS.get(fault_id)
    if fault is None:
        raise HTTPException(404, "no such fault")
    fault.resolved_by = claims["sub"]
    return {"id": fault.id, "note": body.note}


@router.get("/me/shifts")
async def my_shifts(claims: dict = Depends(on_watch)):
    return [s for s in db.SHIFTS.values() if s.keeper_sub == claims["sub"]]


@router.post("/me/shifts/{shift_id}/swap")
async def offer_swap(shift_id: int, body: schemas.SwapRequest, claims: dict = Depends(on_watch)):
    shift = db.SHIFTS.get(shift_id)
    if shift is None or shift.keeper_sub != claims["sub"]:
        raise HTTPException(404, "not your shift")
    shift.offered = True
    return {"offered_to": body.offer_to or "anyone"}


@router.get("/reports/outages", dependencies=[Depends(Signalman("reports:read"))])
async def outage_report():
    return await db.outage_rows()


@router.get("/reports/fuel", dependencies=[Depends(Signalman())])
async def fuel_report():
    totals: dict[str, float] = {}
    for row in db.FUEL_LOG:
        totals[row["station_id"]] = totals.get(row["station_id"], 0.0) + row["litres"]
    return totals
