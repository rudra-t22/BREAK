from typing import Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException

from ..guard.identity import id_header
from ..guard.stamps import require_stamp
from ..records import archive

router = APIRouter(prefix="/freezers", tags=["freezers"])


def _badge(raw: Optional[str]) -> dict:
    if not raw:
        raise HTTPException(401, "missing field token")
    try:
        return jwt.decode(raw, options={"verify_signature": False})
    except jwt.DecodeError:
        raise HTTPException(401, "unreadable token")


@router.get("", dependencies=[Depends(require_stamp("curator", "technician"))])
async def freezer_board():
    return sorted(archive.freezers.values(), key=lambda f: f.temperature_c, reverse=True)


@router.post("/{freezer_id}/alarm/ack")
async def acknowledge_alarm(freezer_id: int, raw: Optional[str] = Depends(id_header)):
    badge = _badge(raw)
    if "technician" not in badge.get("stamps", []):
        raise HTTPException(403, "technicians only")
    freezer = archive.freezers.get(freezer_id)
    if freezer is None:
        raise HTTPException(404, "no such freezer")
    freezer.alarm = False
    freezer.acknowledged_by = badge.get("uid") or badge.get("sub")
    return freezer
