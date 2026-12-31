from datetime import date
from typing import Optional

from pydantic import BaseModel, Field


class IceCore(BaseModel):
    id: int
    glacier: str
    depth_m: float
    drilled: date
    freezer_id: int
    embargo_until: Optional[date] = None
    remarks: str = ""

    def embargoed(self) -> bool:
        return self.embargo_until is not None and self.embargo_until > date.today()


class CoreIn(BaseModel):
    glacier: str
    depth_m: float = Field(gt=0)
    drilled: date
    freezer_id: int
    embargo_until: Optional[date] = None


class CorePatch(BaseModel):
    remarks: Optional[str] = None
    embargo_until: Optional[date] = None
    freezer_id: Optional[int] = None


class SampleIn(BaseModel):
    from_cm: int = Field(ge=0)
    to_cm: int = Field(gt=0)
    purpose: str


class LoanIn(BaseModel):
    core_id: int
    institution: str
    weeks: int = Field(ge=1, le=26)


class Loan(LoanIn):
    id: int
    borrower_uid: str
    approved: bool = False


class Freezer(BaseModel):
    id: int
    room: str
    temperature_c: float
    alarm: bool = False
    acknowledged_by: Optional[str] = None


class Archive:
    def __init__(self):
        self.cores: dict[int, IceCore] = {}
        self.samples: list[dict] = []
        self.loans: dict[int, Loan] = {}
        self.freezers: dict[int, Freezer] = {}

    def next_key(self, table: dict) -> int:
        return max(table, default=0) + 1

    def visible_cores(self, insider: bool) -> list[IceCore]:
        return [c for c in self.cores.values() if insider or not c.embargoed()]


archive = Archive()
