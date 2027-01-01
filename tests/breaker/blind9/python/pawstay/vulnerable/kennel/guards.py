from functools import wraps

from flask import abort, g, redirect, session, url_for

from kennel.storage import get_db


def members_only(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        person_id = session.get("person_id")
        if person_id is None:
            return redirect(url_for("accounts.sign_in"))
        g.person = get_db().execute("SELECT * FROM people WHERE id = ?", (person_id,)).fetchone()
        if g.person is None:
            session.clear()
            return redirect(url_for("accounts.sign_in"))
        return view(*args, **kwargs)

    return wrapped


def team_only(view):
    @wraps(view)
    @members_only
    def wrapped(*args, **kwargs):
        if not g.person["staff"]:
            abort(403)
        return view(*args, **kwargs)

    return wrapped
