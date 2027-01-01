from typing import Optional

from sqlmodel import Field, SQLModel


class Account(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_digest: str
    plan: str = "free"
    staff: bool = False
    diet: str = ""


class Recipe(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    cook_id: int = Field(foreign_key="account.id")
    title: str
    steps: str
    shared: bool = False
