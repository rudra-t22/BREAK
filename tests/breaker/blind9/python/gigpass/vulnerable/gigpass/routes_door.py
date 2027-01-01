from fastapi import APIRouter, Depends, HTTPException

from gigpass.identity import door_staff
from gigpass.mongo import mongo

door_router = APIRouter(prefix="/door", dependencies=[Depends(door_staff)])


@door_router.post("/scan/{entry_code}")
def scan(entry_code: str):
    used = mongo.orders.find_one_and_update(
        {"entry_code": entry_code, "status": "paid"}, {"$set": {"status": "used"}}
    )
    if not used:
        raise HTTPException(404, "Ticket not valid")
    return {"admit": used["seats"]}
