from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select

from ledgerly.auth.dependencies import DbSession, Member, Writer, org_member
from ledgerly.models import Customer
from ledgerly.schemas import CustomerIn, CustomerOut

router = APIRouter(
    prefix="/orgs/{org_id}/customers",
    tags=["customers"],
    dependencies=[Depends(org_member)],
)


@router.get("", response_model=list[CustomerOut])
def list_customers(org_id: int, db: DbSession):
    rows = db.scalars(select(Customer).where(Customer.org_id == org_id))
    return [CustomerOut.model_validate(r, from_attributes=True) for r in rows]


@router.post("", response_model=CustomerOut, status_code=201)
def add_customer(body: CustomerIn, member: Writer, db: DbSession):
    customer = Customer(org_id=member.org_id, name=body.name, email=body.email)
    db.add(customer)
    db.commit()
    return CustomerOut.model_validate(customer, from_attributes=True)


@router.delete("/{customer_id}", status_code=204)
def remove_customer(org_id: int, customer_id: int, member: Member, db: DbSession):
    customer = db.get(Customer, customer_id)
    if customer is None or customer.org_id != org_id:
        raise HTTPException(404, "Customer not found")
    db.delete(customer)
    db.commit()
