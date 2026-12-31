from dataclasses import dataclass, field
from datetime import date
from typing import Optional


@dataclass
class Station:
    id: str
    name: str
    latitude: float
    longitude: float
    lamp_status: str = "lit"
    crew: set = field(default_factory=set)
    access_notes: str = ""


@dataclass
class Fault:
    id: int
    station_id: str
    summary: str
    severity: int
    reported_by: str
    resolved_by: Optional[str] = None


@dataclass
class Shift:
    id: int
    keeper_sub: str
    day: date
    station_id: str
    offered: bool = False


STATIONS: dict[str, Station] = {}
FAULTS: dict[int, Fault] = {}
SHIFTS: dict[int, Shift] = {}
FUEL_LOG: list[dict] = []
TENDER_VISITS: list[dict] = []
WEATHER: dict[str, dict] = {}


def next_fault_id() -> int:
    return max(FAULTS, default=0) + 1


async def station_has_keeper(station_id: str, sub: str) -> bool:
    station = STATIONS.get(station_id)
    return station is not None and sub in station.crew


async def faults_at(station_id: str) -> list[Fault]:
    return [f for f in FAULTS.values() if f.station_id == station_id]


async def outage_rows() -> list[dict]:
    rows = []
    for station in STATIONS.values():
        open_faults = [f for f in FAULTS.values() if f.station_id == station.id and not f.resolved_by]
        if station.lamp_status != "lit" or open_faults:
            rows.append(
                {"station": station.name, "lamp": station.lamp_status, "open": len(open_faults)}
            )
    return rows
