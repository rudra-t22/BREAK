from fastapi import APIRouter

from clinic.core.config import settings
from clinic.core.database import fetch_all, insert
from clinic.schemas import ContactIn

router = APIRouter(prefix="/public", tags=["public"])


@router.get("/doctors")
def list_doctors():
    doctors = fetch_all("profiles", role="doctor")
    return [{"id": d["id"], "name": d["full_name"], "speciality": d["speciality"]} for d in doctors]


@router.get("/opening-hours")
def opening_hours():
    return {"weekdays": "08:00-18:00", "saturday": "09:00-13:00", "contact": settings.support_address}


@router.post("/contact", status_code=202)
def contact(body: ContactIn):
    insert("messages", body.model_dump())
    return {"received": True}
