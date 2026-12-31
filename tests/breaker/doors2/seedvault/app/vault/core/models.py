from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Optional


@dataclass
class Person:
    id: str
    handle: str
    password_hash: str


@dataclass
class Collective:
    id: str
    title: str
    members: dict = field(default_factory=dict)  # person id -> "grower" | "steward"


@dataclass
class SeedLot:
    id: str
    collective_id: str
    species: str
    variety: str
    harvested: date
    grams: float
    germination: list = field(default_factory=list)


@dataclass
class Loan:
    id: str
    person_id: str
    lot_id: str
    grams: float
    returned_on: Optional[date] = None


@dataclass
class Session:
    person_id: str
    expires: datetime
