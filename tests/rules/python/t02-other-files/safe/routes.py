from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

import crud
from deps import current_account

router = APIRouter()
Caller = Annotated[Account, Depends(current_account)]


@router.get("/receipts/{receipt_id}")
def receipt(receipt_id: int, caller: Caller, session: Session = Depends(get_session)):
    return crud.fetch_receipt(session, receipt_id, caller.id)


@router.get("/receipts/{receipt_id}/pdf")
def receipt_pdf(receipt_id: int, caller: Caller, session: Session = Depends(get_session)):
    found = crud.any_receipt(session, receipt_id)
    if found.owner_id != caller.id:
        raise HTTPException(404)
    return found


def my_recipe(recipe_id: int, caller: Caller, session: Session = Depends(get_session)):
    query = select(Recipe).where(Recipe.id == recipe_id).where(Recipe.cook_id == caller.id)
    return session.exec(query.with_for_update()).first()


@router.patch("/recipes/{recipe_id}")
def rename(recipe_id: int, recipe: Recipe = Depends(my_recipe)):
    return recipe


@router.delete("/drafts/{draft_id}")
async def drop_draft(draft_id: str, caller: Caller):
    await db["drafts"].delete_one({"_id": ObjectId(draft_id), "writer_id": caller.id})


@router.post("/recipes/{recipe_id}/like")
def like(recipe_id: int, caller: Caller, session: Session = Depends(get_session)):
    recipe = crud.any_recipe(session, recipe_id)
    session.add(Like(recipe_id=recipe.id, by=caller.id))
