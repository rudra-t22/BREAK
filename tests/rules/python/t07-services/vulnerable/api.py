from fastapi import APIRouter, Depends

from rewards import cash_in

router = APIRouter()


@router.post("/coupons/{word}")
def use_coupon(word: str, me=Depends(get_current_user), session: Session = Depends(get_session)):
    return cash_in(session, word, me)


@router.post("/promo")
async def use_promo(word: str, me=Depends(get_current_user)):
    promo = await db.promos.find_one({"word": word})
    if promo["claimed"]:
        raise HTTPException(409)
    await db.promos.update_one({"_id": promo["_id"]}, {"$set": {"claimed": True}})


@router.post("/gift")
def use_gift(word: str, me=Depends(get_current_user)):
    gift = supabase.table("gifts").select("*").eq("word", word).single().execute().data
    if gift["used"]:
        raise HTTPException(409)
    supabase.table("gifts").update({"used": True}).eq("id", gift["id"]).execute()
