import csv
import io

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from ..security.gates import RANKS, warden_only
from ..store import store

router = APIRouter(prefix="/admin", tags=["admin"])


class RankChange(BaseModel):
    rank: str


@router.get("/members", dependencies=[Depends(warden_only)])
def members():
    return [{"id": m.id, "email": m.email, "rank": m.rank} for m in store.members.values()]


@router.post("/members/{member_id}/rank", dependencies=[Depends(warden_only)])
def change_rank(member_id: int, body: RankChange):
    member = store.members.get(member_id)
    if member is None or body.rank not in RANKS:
        raise HTTPException(status_code=400, detail="Unknown member or rank")
    member.rank = body.rank
    return {"id": member.id, "rank": member.rank}


@router.get("/export", response_class=PlainTextResponse)
def export_members():
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "email", "rank", "hives"])
    for member in store.members.values():
        writer.writerow([member.id, member.email, member.rank, len(store.hives_of(member.id))])
    return buffer.getvalue()
