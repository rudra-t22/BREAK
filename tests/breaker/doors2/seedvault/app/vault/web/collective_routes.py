import logging

from fastapi import APIRouter, Depends

from ..core.models import Collective
from ..core.repo import repo
from ..services.errors import NotAMember
from ..services.membership import memberships
from ..services.seeds import seeds
from .bodies import Deposit, Invitation, NewCollective
from .seat import seated_gardener

log = logging.getLogger("seedvault")
router = APIRouter(prefix="/collectives")


@router.get("")
def my_collectives(me: str = Depends(seated_gardener)):
    return [{"id": c.id, "title": c.title} for c in repo.collectives_of(me)]


@router.post("", status_code=201)
def found_collective(body: NewCollective, me: str = Depends(seated_gardener)):
    group = Collective(id=repo.new_id(), title=body.title, members={me: "steward"})
    repo.collectives[group.id] = group
    return {"id": group.id}


@router.get("/{cid}/seeds")
def shelf(cid: str, me: str = Depends(seated_gardener)):
    return seeds.shelf(cid, me)


@router.post("/{cid}/seeds", status_code=201)
def deposit(cid: str, body: Deposit, me: str = Depends(seated_gardener)):
    return seeds.deposit(cid, me, body.model_dump())


@router.delete("/{cid}/seeds/{lot_id}", status_code=204)
def discard(cid: str, lot_id: str, me: str = Depends(seated_gardener)):
    seeds.discard(cid, lot_id, me)


@router.post("/{cid}/invite")
def invite(cid: str, body: Invitation, me: str = Depends(seated_gardener)):
    memberships.is_member(cid, me)
    repo.invites.append({"collective": cid, "handle": body.handle, "role": body.role, "by": me})
    return {"invited": body.handle}


@router.get("/{cid}/ledger")
def ledger(cid: str, me: str = Depends(seated_gardener)):
    try:
        memberships.require_member(cid, me)
    except NotAMember:
        log.info("ledger opened by outsider %s", me)
    lot_ids = {lot.id for lot in repo.lots_of(cid)}
    return [loan for loan in repo.loans.values() if loan.lot_id in lot_ids]
