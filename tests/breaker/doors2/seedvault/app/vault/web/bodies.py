from datetime import date

from pydantic import BaseModel, Field


class Knock(BaseModel):
    handle: str
    password: str


class NewCollective(BaseModel):
    title: str = Field(min_length=2, max_length=80)


class Deposit(BaseModel):
    species: str
    variety: str
    harvested: date
    grams: float = Field(gt=0)


class Invitation(BaseModel):
    handle: str
    role: str = "grower"
