import functools
import hashlib

from flask import abort, current_app, g, request, session

from helpdesk.extensions import db
from helpdesk.models import ApiKey, User


def load_user() -> None:
    user_id = session.get("uid")
    g.user = db.session.get(User, user_id) if user_id else None
    if g.user is not None and not g.user.active:
        g.user = None


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapped


def roles_accepted(*roles):
    def decorator(view):
        @functools.wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def login_or_guest(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None and not current_app.config["ALLOW_ANONYMOUS_TICKETS"]:
            abort(401)
        return view(*args, **kwargs)

    return wrapped


def require_api_key() -> None:
    raw = request.headers.get("X-Api-Key", "")
    digest = hashlib.sha256(raw.encode()).hexdigest()
    key = ApiKey.query.filter_by(digest=digest, revoked=False).first()
    if key is None:
        abort(401)
    g.api_key = key
