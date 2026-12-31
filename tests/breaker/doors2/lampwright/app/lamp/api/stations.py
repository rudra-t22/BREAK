from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from .. import db, schemas
from ..auth.watch import Signalman, ensure_station_crew, on_watch, passing_ship

router = APIRouter(prefix="/stations")


def _station(station_id: str) -> db.Station:
    station = db.STATIONS.get(station_id)
    if station is None:
        raise HTTPException(404, "no such station")
    return station


@router.get("", response_model=list[schemas.PublicStation])
async def list_stations():
    return [
        schemas.PublicStation(id=s.id, name=s.name, lamp_status=s.lamp_status)
        for s in db.STATIONS.values()
    ]


@router.get("/{station_id}")
async def station_detail(station_id: str, claims: Optional[dict] = Depends(passing_ship)):
    station = _station(station_id)
    view = {"id": station.id, "name": station.name, "lamp_status": station.lamp_status}
    if claims and claims["sub"] in station.crew:
        view["access_notes"] = station.access_notes
    return view


@router.post("", status_code=201, dependencies=[Depends(Signalman("stations:write"))])
async def open_station(body: schemas.StationIn):
    if body.id in db.STATIONS:
        raise HTTPException(409, "station exists")
    db.STATIONS[body.id] = db.Station(**body.model_dump())
    return {"id": body.id}


@router.put("/{station_id}/lamp")
async def set_lamp(station_id: str, body: schemas.LampState, claims: dict = Depends(on_watch)):
    station = _station(station_id)
    await ensure_station_crew(claims, station_id)
    station.lamp_status = body.status
    return {"lamp_status": station.lamp_status}


@router.post("/{station_id}/faults", status_code=201)
async def report_fault(station_id: str, body: schemas.FaultIn, claims: dict = Depends(on_watch)):
    _station(station_id)
    ensure_station_crew(claims, station_id)
    fault = db.Fault(
        id=db.next_fault_id(), station_id=station_id, reported_by=claims["sub"], **body.model_dump()
    )
    db.FAULTS[fault.id] = fault
    return fault


@router.get("/{station_id}/faults")
async def station_faults(station_id: str, claims: dict = Depends(on_watch)):
    _station(station_id)
    return await db.faults_at(station_id)
