from fastapi import Depends, HTTPException, Request

from ..core.config import get_config
from ..core.repo import repo
from ..core.sessions import seats


def seat_token(request: Request):
    return request.cookies.get(get_config().cookie_name)


def seated_gardener(token=Depends(seat_token)) -> str:
    seat = seats.resolve(token)
    if seat is None:
        raise HTTPException(401, "please open a session")
    return seat.person_id


def gardener_profile(person_id: str = Depends(seated_gardener)):
    return repo.people.get(person_id) or person_id
