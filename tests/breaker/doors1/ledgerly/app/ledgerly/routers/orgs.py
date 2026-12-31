from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select

from ledgerly.auth.dependencies import CurrentUser, DbSession, Owner, require_permission
from ledgerly.auth.permissions import MANAGE_PLATFORM, ORG_ROLES, READ_REPORTS
from ledgerly.auth.verifier import Principal
from ledgerly.models import Invoice, Membership, Organisation
from ledgerly.schemas import MemberIn, OrgIn

router = APIRouter(tags=["organisations"])


@router.get("/me")
def who_am_i(user: CurrentUser, db: DbSession):
    rows = db.scalars(select(Membership).where(Membership.user_sub == user.sub))
    return {"email": user.email, "orgs": [{"id": m.org_id, "role": m.role} for m in rows]}


@router.post("/orgs", status_code=201)
def create_org(body: OrgIn, user: CurrentUser, db: DbSession):
    org = Organisation(name=body.name, vat_number=body.vat_number)
    db.add(org)
    db.flush()
    db.add(Membership(org_id=org.id, user_sub=user.sub, email=user.email, role="owner"))
    db.commit()
    return {"id": org.id}


@router.post("/orgs/{org_id}/members", status_code=201)
def add_member(body: MemberIn, owner: Owner, db: DbSession):
    if body.role not in ORG_ROLES:
        raise HTTPException(422, "Unknown role")
    existing = db.scalar(
        select(Membership).where(
            Membership.org_id == owner.org_id, Membership.user_sub == body.user_sub
        )
    )
    if existing:
        raise HTTPException(409, "Already a member")
    db.add(Membership(org_id=owner.org_id, **body.model_dump()))
    db.commit()
    return {"ok": True}


@router.get("/admin/revenue")
def platform_revenue(
    db: DbSession,
    user: Annotated[Principal, Depends(require_permission(READ_REPORTS, MANAGE_PLATFORM))],
):
    total = db.scalar(select(func.sum(Invoice.amount_cents)).where(Invoice.status == "paid"))
    return {"paid_cents": total or 0, "requested_by": user.email}


@router.delete("/admin/orgs/{org_id}", status_code=204)
def purge_org(
    org_id: int,
    db: DbSession,
    check=Depends(lambda: require_permission(MANAGE_PLATFORM)),
):
    org = db.get(Organisation, org_id)
    if org is None:
        raise HTTPException(404, "Not found")
    db.delete(org)
    db.commit()
