from typing import Literal, Optional

from pydantic import BaseModel, Field


class StationIn(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9-]{3,32}$")
    name: str
    latitude: float
    longitude: float
    access_notes: str = ""


class LampState(BaseModel):
    status: Literal["lit", "dim", "dark", "maintenance"]


class FaultIn(BaseModel):
    summary: str = Field(min_length=3, max_length=200)
    severity: int = Field(ge=1, le=5)


class Resolution(BaseModel):
    note: str = ""


class SwapRequest(BaseModel):
    offer_to: Optional[str] = None


class PublicStation(BaseModel):
    id: str
    name: str
    lamp_status: str
