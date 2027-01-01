from fastapi import FastAPI

from api import accounts, backoffice, coach, recipes
from core.database import init_db

init_db()
app = FastAPI(title="Meal Coach")

for module in (accounts, recipes, coach, backoffice):
    app.include_router(module.router)
