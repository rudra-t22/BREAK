import mollie
from fastapi import APIRouter, Depends

router = APIRouter()


@router.get("/thanks/{number}")
async def thanks(number: str, me=Depends(get_current_user)):
    await db.orders.update_one({"_id": number, "buyer": me["_id"]}, {"$set": {"status": "paid"}})
    return {"ok": True}


@router.get("/tickets/{number}/return")
def came_back(number: int, result: str, me=Depends(get_current_user)):
    if result == "ok":
        conn.execute(
            text("UPDATE tickets SET paid = true WHERE id = :id AND user_id = :me"),
            {"id": number, "me": me.id},
        )
    return {"ok": True}
