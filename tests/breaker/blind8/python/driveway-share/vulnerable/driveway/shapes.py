from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class SignUp(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    plate: str = Field(default="", max_length=12)


class DriverPatch(BaseModel):
    plate: str | None = None
    is_admin: bool | None = None


class DriverOut(BaseModel):
    id: int
    email: str
    plate: str
    is_admin: bool


class SpotIn(BaseModel):
    street: str = Field(max_length=120)
    gate_code: str = Field(max_length=20)
    cents_per_hour: int = Field(ge=50, le=5000)


class SpotOut(BaseModel):
    id: int
    street: str
    cents_per_hour: int


class StayIn(BaseModel):
    spot_id: int
    starts: datetime
    hours: int = Field(ge=1, le=72)
    price_cents: int = Field(ge=50)
