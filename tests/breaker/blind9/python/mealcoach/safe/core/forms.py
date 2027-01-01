from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=10, max_length=128)


class ProfilePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diet: Optional[str] = Field(default=None, max_length=200)


class RecipeForm(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    steps: str = Field(min_length=1, max_length=5000)
    shared: bool = False


class Question(BaseModel):
    message: str = Field(min_length=1, max_length=1000)
    goal: str = Field(default="eat more vegetables", max_length=200)
