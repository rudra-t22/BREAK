from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException

from clinic.core.auth import ManagerUser, Role, User, require_roles
from clinic.core.config import settings
from clinic.core.database import fetch_all, insert, update
from clinic.schemas import StaffInvite

router = APIRouter(prefix="/admin", tags=["admin"])

manager = require_roles(Role.manager)


@router.post("/staff", status_code=201)
def invite_staff(body: StaffInvite, user: ManagerUser):
    if body.role not in {r.value for r in Role}:
        raise HTTPException(422, "Unknown role")
    return insert("invites", {**body.model_dump(), "invited_by": user.id})


@router.put("/staff/{staff_id}/role")
def change_role(staff_id: str, role: Role, user: Annotated[User, Depends(manager)]):
    return update("profiles", staff_id, {"role": role.value})


@router.get("/messages")
def inbox(user: Annotated[User, Depends(manager)]):
    return fetch_all("messages")


@router.get("/audit")
def audit_log(limit: int = 100):
    return fetch_all("audit")[:limit]


@router.post("/reminders/run")
def run_reminders(x_reminder_key: Annotated[str, Header()]):
    if x_reminder_key != settings.reminder_key:
        raise HTTPException(403, "Wrong key")
    due = fetch_all("appointments", reminded=False)
    for row in due:
        update("appointments", row["id"], {"reminded": True})
    return {"sent": len(due)}
