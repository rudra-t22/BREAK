from typing import Annotated

from fastapi import APIRouter, Depends

router = APIRouter()
Me = Annotated[Person, Depends(get_current_user)]


@router.post("/plan")
def plan(wish: Wish, me: Me):
    rules = f"Plan a trip in {me.language}."
    return client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "system", "content": rules}, {"role": "user", "content": wish.text}],
    )
