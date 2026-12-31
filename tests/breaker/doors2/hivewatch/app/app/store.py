from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Member:
    id: int
    email: str
    password_hash: str
    rank: str = "apprentice"


@dataclass
class Hive:
    id: int
    owner_id: int
    name: str
    apiary: str
    queen_line: str = "unknown"


@dataclass
class Inspection:
    id: int
    hive_id: int
    author_id: int
    brood_frames: int
    varroa_count: int
    notes: str
    approved: bool = False
    created: datetime = field(default_factory=datetime.utcnow)


@dataclass
class Sensor:
    key_digest: str
    hive_id: int
    label: str


class Store:
    def __init__(self) -> None:
        self.members: dict[int, Member] = {}
        self.hives: dict[int, Hive] = {}
        self.inspections: dict[int, Inspection] = {}
        self.sensors: dict[str, Sensor] = {}
        self.readings: list[dict] = []
        self._next = 100

    def next_id(self) -> int:
        self._next += 1
        return self._next

    def member_by_email(self, email: str) -> Optional[Member]:
        for member in self.members.values():
            if member.email == email.lower():
                return member
        return None

    def hives_of(self, owner_id: int) -> list[Hive]:
        return [h for h in self.hives.values() if h.owner_id == owner_id]

    def inspections_for(self, hive_id: int) -> list[Inspection]:
        found = [i for i in self.inspections.values() if i.hive_id == hive_id]
        return sorted(found, key=lambda i: i.created, reverse=True)

    def latest_reading(self, hive_id: int) -> Optional[dict]:
        for reading in reversed(self.readings):
            if reading["hive_id"] == hive_id:
                return reading
        return None


store = Store()
