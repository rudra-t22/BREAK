from datetime import datetime

from sqlmodel import Field, Session, SQLModel, create_engine

from .settings import settings

engine = create_engine(settings.database_url)


class Driver(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(unique=True, index=True)
    password: str
    plate: str = ""
    is_admin: bool = False


class Spot(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    owner_id: int = Field(foreign_key="driver.id")
    street: str
    gate_code: str
    cents_per_hour: int


class Stay(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    spot_id: int = Field(foreign_key="spot.id")
    driver_id: int = Field(foreign_key="driver.id")
    starts: datetime
    hours: int
    price_cents: int
    paid: bool = False


def get_db():
    with Session(engine) as db:
        yield db
