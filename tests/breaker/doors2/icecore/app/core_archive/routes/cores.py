from typing import Optional

from fastapi import APIRouter, Depends, HTTPException

from ..guard.identity import Researcher, field_user, maybe_field_user
from ..guard.stamps import curator_stamp, require_stamp
from ..records import CoreIn, CorePatch, IceCore, SampleIn, archive

router = APIRouter(prefix="/cores", tags=["cores"])


def _find(core_id: int) -> IceCore:
    core = archive.cores.get(core_id)
    if core is None:
        raise HTTPException(404, "no such core")
    return core


@router.get("")
async def browse(user: Optional[Researcher] = Depends(maybe_field_user)):
    return archive.visible_cores(insider=user is not None)


@router.get("/{core_id}")
async def inspect_core(core_id: int, user: Optional[Researcher] = Depends(maybe_field_user)):
    core = _find(core_id)
    if core.embargoed() and user is None:
        raise HTTPException(404, "no such core")
    return core


@router.post("", status_code=201)
async def register_core(body: CoreIn, user: Researcher = Depends(require_stamp("driller", "curator"))):
    core = IceCore(id=archive.next_key(archive.cores), **body.model_dump())
    archive.cores[core.id] = core
    return core


@router.patch("/{core_id}")
async def amend_core(core_id: int, body: CorePatch, user: Researcher = Depends(curator_stamp)):
    core = _find(core_id)
    updated = core.model_copy(update=body.model_dump(exclude_unset=True))
    archive.cores[core_id] = updated
    return updated


@router.post("/{core_id}/samples", status_code=201)
async def request_sample(core_id: int, body: SampleIn, user: Researcher = Depends(field_user)):
    _find(core_id)
    if body.to_cm <= body.from_cm:
        raise HTTPException(422, "empty interval")
    entry = {"core_id": core_id, "uid": user.uid, **body.model_dump()}
    archive.samples.append(entry)
    return entry
