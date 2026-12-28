from fastapi import APIRouter, Depends, FastAPI

from routers import reports

app = FastAPI()
router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])


@router.get("/users")
async def list_users(db=Depends(get_db)):
    return db.query(User).all()


@app.get("/admin/settings")
def settings(user: CurrentAdmin):
    return {}


app.include_router(router)
app.include_router(reports.router, prefix="/admin", dependencies=[Depends(require_admin)])
