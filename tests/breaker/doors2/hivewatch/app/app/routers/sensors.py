import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..security.devices import digest, probe_device
from ..security.gates import current_beekeeper, warden_only
from ..store import Sensor, store

router = APIRouter(prefix="/sensors", tags=["sensors"])


class Reading(BaseModel):
    weight_kg: float
    brood_temp_c: float
    humidity: float


class NewProbe(BaseModel):
    hive_id: int
    label: str


@router.post("/readings", status_code=202)
def push_reading(body: Reading, sensor: Sensor = Depends(probe_device)):
    store.readings.append(
        {"hive_id": sensor.hive_id, "at": datetime.now(timezone.utc), **body.model_dump()}
    )
    return {"accepted": True}


@router.get("/{hive_id}/latest")
def latest(hive_id: int, user: dict = Depends(current_beekeeper)):
    hive = store.hives.get(hive_id)
    if hive is None or hive.owner_id != user["id"]:
        raise HTTPException(status_code=404, detail="No such hive")
    return store.latest_reading(hive_id) or {}


@router.post("/register", status_code=201)
def register_probe(body: NewProbe, user: dict = Depends(warden_only)):
    if body.hive_id not in store.hives:
        raise HTTPException(status_code=404, detail="No such hive")
    raw = secrets.token_urlsafe(32)
    store.sensors[digest(raw)] = Sensor(digest(raw), body.hive_id, body.label)
    return {"probe_key": raw}
