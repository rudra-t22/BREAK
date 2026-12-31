from functools import wraps

import jwt
from flask import current_app, g, request

from .errors import LoftError


def read_performer() -> dict:
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        raise LoftError("Please sign in at the stage door", 401)
    try:
        claims = jwt.decode(
            header[7:],
            current_app.config["SUPABASE_JWT_SECRET"],
            algorithms=["HS256"],
            audience="authenticated",
        )
    except jwt.InvalidTokenError:
        raise LoftError("That pass is not valid", 401)
    meta = claims.get("app_metadata", {})
    return {
        "id": claims["sub"],
        "email": claims.get("email", ""),
        "crew": meta.get("crew", []),
    }


def backstage(view):
    @wraps(view)
    def guarded(*args, **kwargs):
        g.performer = read_performer()
        return view(*args, **kwargs)

    return guarded


def crew_call(*roles):
    def decorate(view):
        @wraps(view)
        @backstage
        def guarded(*args, **kwargs):
            if not set(roles) & set(g.performer["crew"]):
                raise LoftError("Your name is not on the call sheet", 403)
            return view(*args, **kwargs)

        return guarded

    return decorate
