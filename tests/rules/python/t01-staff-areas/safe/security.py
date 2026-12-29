from typing import Annotated

from fastapi import Depends, Header, HTTPException


def signed_in(authorization: str = Header("")):
    person = read_jwt(authorization)
    if person is None:
        raise HTTPException(401, "No valid login")
    return person


Visitor = Annotated[Person, Depends(signed_in)]


def only_librarians(person: Visitor):
    if person.role != "librarian":
        raise HTTPException(403)
    return person


Librarian = Annotated[Person, Depends(only_librarians)]
