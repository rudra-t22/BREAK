from pydantic import BaseModel, EmailStr, Field


class JoinRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=72)
    display_name: str = Field(min_length=1, max_length=80)
    role: str = "borrower"


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoanRequest(BaseModel):
    tool_id: int
    units: int
    note: str = Field(default="", max_length=300)


class ToolIn(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    shelf: str = Field(max_length=40)
    in_stock: int = Field(ge=0, le=500)
