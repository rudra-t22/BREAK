from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from postgrest.exceptions import APIError

from .deps import db, resident

router = APIRouter(prefix="/api/reports", tags=["reports"])


class NewReport(BaseModel):
    kind: Literal["traffic", "building", "party", "other"]
    details: str = Field(min_length=5, max_length=800)
    lat: float = Field(ge=-90, le=90)
    lng: float = Field(ge=-180, le=180)


@router.get("")
def open_reports():
    return db.table("reports").select("id, kind, lat, lng, confirmations").eq("closed", False).execute().data


@router.post("", status_code=201)
def create(report: NewReport, me: dict = Depends(resident)):
    row = {**report.model_dump(), "resident_id": me["id"]}
    return db.table("reports").insert(row).execute().data[0]


@router.post("/{report_id}/confirm")
def confirm(report_id: int, me: dict = Depends(resident)):
    """Every resident can confirm a report once. Ten confirmations alert the city."""
    mine = {"report_id": report_id, "resident_id": me["id"]}
    try:
        db.table("confirmations").insert(mine).execute()
    except APIError as err:
        if err.code == "23505":
            raise HTTPException(409, "You already confirmed this")
        raise HTTPException(400, "Could not confirm")
    db.rpc("add_confirmation", {"report": report_id}).execute()
    return {"ok": True}


@router.delete("/{report_id}", status_code=204)
def withdraw(report_id: int, me: dict = Depends(resident)):
    gone = db.table("reports").delete().eq("id", report_id).eq("resident_id", me["id"]).execute()
    if not gone.data:
        raise HTTPException(404, "Not your report")
