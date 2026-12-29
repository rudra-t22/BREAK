from typing import Annotated

from fastapi import APIRouter, Depends

import crud
from deps import current_account

router = APIRouter()
Caller = Annotated[Account, Depends(current_account)]


@router.get("/receipts/{receipt_id}")
def receipt(receipt_id: int, caller: Caller, session: Session = Depends(get_session)):
    return crud.fetch_receipt(session, receipt_id)


def recipe_or_404(recipe_id: int, session: Session = Depends(get_session)):
    recipe = session.exec(select(Recipe).where(Recipe.id == recipe_id)).first()
    if recipe is None:
        raise HTTPException(404)
    return recipe


@router.patch("/recipes/{recipe_id}")
def rename(recipe_id: int, caller: Caller, recipe: Recipe = Depends(recipe_or_404)):
    return recipe


@router.delete("/drafts/{draft_id}")
async def drop_draft(draft_id: str, caller: Caller):
    await db["drafts"].delete_one({"_id": ObjectId(draft_id)})
