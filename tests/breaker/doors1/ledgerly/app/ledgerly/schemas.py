from datetime import date

from pydantic import BaseModel, EmailStr, Field


class CustomerIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: EmailStr


class CustomerOut(CustomerIn):
    id: int


class InvoiceIn(BaseModel):
    customer_id: int
    amount_cents: int = Field(gt=0)
    currency: str = Field(default="EUR", min_length=3, max_length=3)
    due_on: date


class InvoiceOut(BaseModel):
    id: int
    number: str
    amount_cents: int
    currency: str
    status: str
    due_on: date


class MemberIn(BaseModel):
    user_sub: str
    email: EmailStr
    role: str = "viewer"


class OrgIn(BaseModel):
    name: str
    vat_number: str | None = None


class BankEvent(BaseModel):
    reference: str
    amount_cents: int
    currency: str
