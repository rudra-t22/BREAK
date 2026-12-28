from fastapi import APIRouter, Depends, FastAPI

app = FastAPI()
router = APIRouter(prefix="/admin")


@router.get("/users")
async def list_users(db=Depends(get_db)):
    return db.query(User).all()


app.include_router(router)
