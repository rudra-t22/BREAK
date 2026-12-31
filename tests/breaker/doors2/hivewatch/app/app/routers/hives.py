from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from ..security.gates import current_beekeeper, keeper_only, warden_only
from ..security.tokens import peek_token, strip_scheme
from ..store import Hive, store

router = APIRouter(prefix="/hives", tags=["hives"])


class NewHive(BaseModel):
    name: str
    apiary: str
    queen_line: str = "unknown"


def _own_hive(hive_id: int, user: dict) -> Hive:
    hive = store.hives.get(hive_id)
    if hive is None or hive.owner_id != user["id"]:
        raise HTTPException(status_code=404, detail="No such hive")
    return hive


@router.get("")
def list_hives(user: dict = Depends(current_beekeeper)):
    return store.hives_of(user["id"])


@router.post("", status_code=201)
def create_hive(body: NewHive, user: dict = Depends(keeper_only)):
    hive = Hive(id=store.next_id(), owner_id=user["id"], **body.model_dump())
    store.hives[hive.id] = hive
    return hive


@router.get("/{hive_id}")
def show_hive(hive_id: int, user: dict = Depends(current_beekeeper)):
    return _own_hive(hive_id, user)


@router.delete("/{hive_id}", status_code=204)
def remove_hive(hive_id: int, user: dict = Depends(warden_only)):
    if store.hives.pop(hive_id, None) is None:
        raise HTTPException(status_code=404, detail="No such hive")


@router.get("/{hive_id}/queen-line")
def queen_line(hive_id: int, authorization: str = Header(default="")):
    viewer: Optional[str] = None
    if authorization:
        viewer = peek_token(strip_scheme(authorization)).get("sub")
    hive = store.hives.get(hive_id)
    if hive is None:
        raise HTTPException(status_code=404, detail="No such hive")
    return {"hive": hive.name, "queen_line": hive.queen_line, "viewer": viewer}
