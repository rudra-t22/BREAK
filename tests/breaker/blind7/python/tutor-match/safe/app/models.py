from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr
from sqlmodel import Field, SQLModel


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    email: str = Field(unique=True, index=True)
    full_name: str
    role: str = "student"
    subjects: str = ""
    approved: bool = False
    login_code: str | None = None
    login_code_expires: datetime | None = None


class Lesson(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    student_id: int = Field(foreign_key="user.id")
    tutor_id: int = Field(foreign_key="user.id")
    starts_at: datetime
    private_notes: str = ""


class SignUp(BaseModel):
    email: EmailStr
    full_name: str
    subjects: str = ""
    # Coordinators are set by hand in the database. Tutors still need approval.
    role: Literal["student", "tutor"] = "student"


class LessonIn(BaseModel):
    tutor_id: int
    starts_at: datetime
    private_notes: str = ""


class NotesIn(BaseModel):
    private_notes: str
