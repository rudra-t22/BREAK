from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Response

from ..core.config import get_config
from ..core.repo import repo
from ..core.sessions import seats
from .bodies import Knock
from .seat import seat_token, seated_gardener

router = APIRouter(prefix="/session")
hasher = PasswordHasher()


@router.post("/open")
def open_session(body: Knock, response: Response):
    person = repo.person_by_handle(body.handle)
    if person is None:
        raise HTTPException(401, "unknown handle or password")
    try:
        hasher.verify(person.password_hash, body.password)
    except VerifyMismatchError:
        raise HTTPException(401, "unknown handle or password")
    response.set_cookie(
        get_config().cookie_name, seats.open(person.id), httponly=True, secure=True, samesite="lax"
    )
    return {"hello": person.handle}


@router.post("/close", dependencies=[Depends(seated_gardener)])
def close_session(response: Response, token=Depends(seat_token)):
    seats.close(token or "")
    response.delete_cookie(get_config().cookie_name)
    return {"bye": True}
