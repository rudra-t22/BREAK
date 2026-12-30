from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import SQLModel, select

from . import stays
from .security import Db, Me, admin, hasher, make_token
from .shapes import DriverOut, DriverPatch, SignUp, SpotIn, SpotOut
from .tables import Driver, Spot, engine

SQLModel.metadata.create_all(engine)
app = FastAPI(title="Driveway Share")
app.include_router(stays.router)


@app.post("/drivers", response_model=DriverOut, status_code=201)
def sign_up(data: SignUp, db: Db):
    if db.exec(select(Driver).where(Driver.email == data.email)).first():
        raise HTTPException(400, "Could not create that account")
    driver = Driver(email=data.email, password=hasher.hash(data.password), plate=data.plate)
    db.add(driver)
    db.commit()
    db.refresh(driver)
    return driver


@app.post("/token")
def token(form: Annotated[OAuth2PasswordRequestForm, Depends()], db: Db):
    driver = db.exec(select(Driver).where(Driver.email == form.username)).first()
    if not driver or not hasher.verify(form.password, driver.password):
        raise HTTPException(401, "Wrong email or password")
    return {"access_token": make_token(driver), "token_type": "bearer"}


@app.patch("/drivers/me", response_model=DriverOut)
def update_me(patch: DriverPatch, me: Me, db: Db):
    for field, value in patch.model_dump(exclude_none=True).items():
        setattr(me, field, value)
    db.add(me)
    db.commit()
    db.refresh(me)
    return me


@app.get("/drivers", response_model=list[DriverOut], dependencies=[Depends(admin)])
def all_drivers(db: Db):
    return db.exec(select(Driver)).all()


@app.get("/spots", response_model=list[SpotOut])
def spots(db: Db, street: str = ""):
    return db.exec(select(Spot).where(Spot.street.contains(street)).limit(50)).all()


@app.post("/spots", response_model=SpotOut, status_code=201)
def add_spot(data: SpotIn, me: Me, db: Db):
    spot = Spot(**data.model_dump(), owner_id=me.id)
    db.add(spot)
    db.commit()
    db.refresh(spot)
    return spot


@app.put("/spots/{spot_id}", response_model=SpotOut)
def edit_spot(spot_id: int, data: SpotIn, me: Me, db: Db):
    spot = db.get(Spot, spot_id)
    if spot is None:
        raise HTTPException(404, "No such spot")
    spot.sqlmodel_update(data.model_dump())
    db.add(spot)
    db.commit()
    db.refresh(spot)
    return spot
