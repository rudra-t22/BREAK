from fastapi import APIRouter, Depends, HTTPException
from sqlmodel import Session, or_, select

from core.auth import signed_in
from core.database import db_session
from core.forms import RecipeForm
from core.tables import Account, Recipe

router = APIRouter(prefix="/recipes")


def own_recipe(recipe_id: int, account: Account = Depends(signed_in), session: Session = Depends(db_session)) -> Recipe:
    recipe = session.get(Recipe, recipe_id)
    if recipe is None or recipe.cook_id != account.id:
        raise HTTPException(404, "Recipe not found")
    return recipe


@router.get("/public/{recipe_id}")
def public_recipe(recipe_id: int, session: Session = Depends(db_session)):
    recipe = session.get(Recipe, recipe_id)
    if recipe is None or not recipe.shared:
        raise HTTPException(404, "Recipe not found")
    return {"title": recipe.title, "steps": recipe.steps}


@router.get("")
def list_recipes(account: Account = Depends(signed_in), session: Session = Depends(db_session)):
    query = select(Recipe).where(or_(Recipe.cook_id == account.id, Recipe.shared == True))
    return session.exec(query).all()


@router.post("", status_code=201)
def create_recipe(form: RecipeForm, account: Account = Depends(signed_in), session: Session = Depends(db_session)):
    recipe = Recipe(cook_id=account.id, **form.model_dump())
    session.add(recipe)
    session.commit()
    session.refresh(recipe)
    return recipe


@router.put("/{recipe_id}")
def update_recipe(
    recipe_id: int,
    form: RecipeForm,
    account: Account = Depends(signed_in),
    session: Session = Depends(db_session),
):
    recipe = session.get(Recipe, recipe_id)
    if recipe is None:
        raise HTTPException(404, "Recipe not found")
    recipe.title = form.title
    recipe.steps = form.steps
    recipe.shared = form.shared
    session.add(recipe)
    session.commit()
    return {"saved": recipe_id_of(recipe)}


def recipe_id_of(recipe: Recipe) -> int:
    return recipe.id


@router.delete("/{recipe_id}")
def delete_recipe(recipe: Recipe = Depends(own_recipe), session: Session = Depends(db_session)):
    session.delete(recipe)
    session.commit()
    return {"deleted": True}
