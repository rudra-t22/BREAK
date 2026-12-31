from fastapi import APIRouter, Depends, HTTPException

from clinic.core.auth import CurrentUser, DoctorUser, Role, get_current_user, require_roles
from clinic.core.database import fetch_all, fetch_one, insert
from clinic.schemas import PrescriptionIn, RecordIn

router = APIRouter(
    prefix="/records",
    tags=["records"],
    dependencies=[Depends(get_current_user)],
)


@router.get("/patients/{patient_id}")
def patient_history(patient_id: str):
    return {
        "records": fetch_all("records", patient_id=patient_id),
        "prescriptions": fetch_all("prescriptions", patient_id=patient_id),
    }


@router.post("", status_code=201)
def write_record(body: RecordIn, doctor: DoctorUser):
    row = body.model_dump()
    row["author_id"] = doctor.id
    return insert("records", row)


@router.get("/{record_id}")
def one_record(record_id: str, user: CurrentUser):
    record = fetch_one("records", id=record_id)
    if record is None:
        raise HTTPException(404, "Record not found")
    if record["patient_id"] != user.id and user.role not in (Role.doctor, Role.nurse):
        raise HTTPException(404, "Record not found")
    return record


@router.post(
    "/prescriptions",
    status_code=201,
    dependencies=[Depends(require_roles(Role.doctor))],
)
def prescribe(body: PrescriptionIn):
    return insert("prescriptions", body.model_dump(mode="json"))
