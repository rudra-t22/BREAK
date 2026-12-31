from datetime import date, datetime

from pydantic import BaseModel, EmailStr, Field


class AppointmentIn(BaseModel):
    doctor_id: str
    starts_at: datetime
    reason: str = Field(max_length=500)


class Reschedule(BaseModel):
    starts_at: datetime


class RecordIn(BaseModel):
    patient_id: str
    summary: str
    diagnosis_code: str | None = None


class PrescriptionIn(BaseModel):
    patient_id: str
    medication: str
    dosage: str
    until: date


class StaffInvite(BaseModel):
    email: EmailStr
    role: str


class ContactIn(BaseModel):
    name: str
    email: EmailStr
    message: str = Field(max_length=2000)
