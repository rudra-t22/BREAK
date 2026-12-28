from pydantic import BaseModel


class Line(BaseModel):
    sku: str
    qty: int


class Booking(BaseModel):
    room: int
    nights: Optional[int] = 1
