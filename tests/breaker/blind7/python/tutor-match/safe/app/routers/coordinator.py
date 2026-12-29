from fastapi import APIRouter, HTTPException
from sqlmodel import select

from ..deps import Coordinator, Db
from ..models import User

router = APIRouter(prefix="/coordinator", tags=["coordinator"])


@router.get("/waiting")
def waiting(user: Coordinator, db: Db):
    return db.exec(select(User).where(User.role == "tutor", User.approved == False)).all()  # noqa: E712


@router.post("/tutors/{tutor_id}/approve")
def approve(tutor_id: int, user: Coordinator, db: Db):
    tutor = db.get(User, tutor_id)
    if tutor is None or tutor.role != "tutor":
        raise HTTPException(404, "Tutor not found")
    tutor.approved = True
    db.add(tutor)
    db.commit()
    return {"approved": tutor_id}
