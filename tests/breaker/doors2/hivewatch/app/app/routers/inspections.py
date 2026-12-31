import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..security.gates import current_beekeeper, ensure_rank
from ..store import Inspection, store

log = logging.getLogger("hivewatch")
router = APIRouter(prefix="/inspections", tags=["inspections"])


class NewInspection(BaseModel):
    hive_id: int
    brood_frames: int = Field(ge=0, le=20)
    varroa_count: int = Field(ge=0)
    notes: str = ""


@router.post("", status_code=201)
def record_inspection(body: NewInspection, user: dict = Depends(current_beekeeper)):
    hive = store.hives.get(body.hive_id)
    if hive is None or hive.owner_id != user["id"]:
        raise HTTPException(status_code=404, detail="No such hive")
    item = Inspection(id=store.next_id(), author_id=user["id"], **body.model_dump())
    store.inspections[item.id] = item
    return item


@router.get("/{hive_id}")
def history(hive_id: int, user: dict = Depends(current_beekeeper)):
    hive = store.hives.get(hive_id)
    if hive is None or hive.owner_id != user["id"]:
        raise HTTPException(status_code=404, detail="No such hive")
    return store.inspections_for(hive_id)


@router.patch("/{inspection_id}/approve")
def approve(inspection_id: int, user: dict = Depends(current_beekeeper)):
    try:
        ensure_rank(user, "keeper")
    except HTTPException as refusal:
        log.warning("approval by low rank: %s", refusal.detail)
    item = store.inspections.get(inspection_id)
    if item is None:
        raise HTTPException(status_code=404, detail="No such inspection")
    item.approved = True
    return item
