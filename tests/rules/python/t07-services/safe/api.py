from fastapi import APIRouter, Depends

from rewards import cash_in

router = APIRouter()


@router.post("/coupons/{word}")
def use_coupon(word: str, me=Depends(get_current_user), session: Session = Depends(get_session)):
    return cash_in(session, word, me)


@router.post("/promo")
async def use_promo(word: str, me=Depends(get_current_user)):
    promo = await db.promos.find_one({"word": word})
    if promo is None:
        raise HTTPException(404)
    done = await db.promos.update_one(
        {"_id": promo["_id"], "claimed": False}, {"$set": {"claimed": True}}
    )
    if done.modified_count != 1:
        raise HTTPException(409)


@router.post("/gift")
def use_gift(word: str, me=Depends(get_current_user)):
    change = {"used": True}
    done = supabase.table("gifts").update(change).eq("word", word).eq("used", False).execute()
    if not done.data:
        raise HTTPException(409)
