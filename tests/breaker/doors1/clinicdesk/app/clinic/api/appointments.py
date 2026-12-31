from fastapi import APIRouter, HTTPException

from clinic.core.auth import ClinicalUser, CurrentUser, Role
from clinic.core.database import fetch_all, fetch_one, insert, remove, update
from clinic.schemas import AppointmentIn, Reschedule

router = APIRouter(prefix="/appointments", tags=["appointments"])


def own_or_staff(appointment_id: str, user) -> dict:
    appointment = fetch_one("appointments", id=appointment_id)
    if appointment is None:
        raise HTTPException(404, "Appointment not found")
    if user.role == Role.patient and appointment["patient_id"] != user.id:
        raise HTTPException(404, "Appointment not found")
    return appointment


@router.get("/mine")
def my_appointments(user: CurrentUser):
    return fetch_all("appointments", patient_id=user.id)


@router.post("", status_code=201)
def book(body: AppointmentIn, user: CurrentUser):
    taken = fetch_one("appointments", doctor_id=body.doctor_id, starts_at=body.starts_at.isoformat())
    if taken:
        raise HTTPException(409, "That slot is taken")
    row = body.model_dump(mode="json")
    row["patient_id"] = user.id
    return insert("appointments", row)


@router.patch("/{appointment_id}")
def reschedule(appointment_id: str, body: Reschedule, user: CurrentUser):
    own_or_staff(appointment_id, user)
    return update("appointments", appointment_id, {"starts_at": body.starts_at.isoformat()})


@router.delete("/{appointment_id}", status_code=204)
def cancel(appointment_id: str, user: CurrentUser):
    appointment = fetch_one("appointments", id=appointment_id)
    if appointment is None:
        raise HTTPException(404, "Appointment not found")
    remove("appointments", appointment_id)


@router.get("/day/{day}")
def day_sheet(day: str, staff: ClinicalUser):
    rows = fetch_all("appointments")
    return [r for r in rows if r["starts_at"].startswith(day)]
