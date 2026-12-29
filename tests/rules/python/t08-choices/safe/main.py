from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter()


class Join(BaseModel):
    email: str
    role: Literal["reader", "listener"] = "reader"


@router.post("/join")
def join(form: Join):
    return Account(email=form.email, role=form.role)


@router.post("/texts/publish")
def publish(me=Depends(get_current_user)):
    if me.role != "editor":
        raise HTTPException(403)
