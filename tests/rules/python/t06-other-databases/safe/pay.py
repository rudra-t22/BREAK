import httpx
import mollie
from fastapi import APIRouter, Depends

from payments import settled

router = APIRouter()


@router.get("/thanks/{number}")
async def thanks(number: str, me=Depends(get_current_user)):
    order = await db.orders.find_one({"_id": number, "buyer": me["_id"]})
    answer = httpx.get(f"{PAYMENT_API}/{order['reference']}", timeout=5)
    if answer.json()["state"] == "done":
        await db.orders.update_one({"_id": number}, {"$set": {"status": "paid"}})
    return {"ok": True}


@router.get("/tickets/{number}/return")
def came_back(number: int, me=Depends(get_current_user)):
    if settled(number, me.id):
        conn.execute(
            text("UPDATE tickets SET paid = true WHERE id = :id AND user_id = :me"),
            {"id": number, "me": me.id},
        )
    return {"ok": True}


@router.post("/tickets/{number}/hide")
def hide(number: int, me=Depends(get_current_user)):
    conn.execute(
        text("UPDATE tickets SET hidden = true WHERE paid = true AND id = :id AND user_id = :me"),
        {"id": number, "me": me.id},
    )
