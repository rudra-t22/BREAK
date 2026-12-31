import json

from fastapi import APIRouter, Depends, HTTPException

from .. import db
from ..auth.hooks import tender_signature, weather_signature

router = APIRouter(prefix="/webhooks")


def _parse(raw: bytes) -> dict:
    try:
        return json.loads(raw)
    except ValueError:
        raise HTTPException(400, "not json")


@router.post("/tenders")
async def tender_visit(raw: bytes = Depends(tender_signature)):
    event = _parse(raw)
    db.TENDER_VISITS.append(event)
    if "litres" in event:
        db.FUEL_LOG.append({"station_id": event["station_id"], "litres": float(event["litres"])})
    return {"received": True}


@router.post("/weather")
async def weather_update(raw: bytes = Depends(weather_signature)):
    event = _parse(raw)
    db.WEATHER[event.get("station_id", "unknown")] = event
    return {"received": True}
