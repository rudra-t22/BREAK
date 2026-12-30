from functools import wraps

from flask import abort, g, redirect, session

from database import cursor


def load_person():
    g.person = None
    if "pid" in session:
        with cursor() as cur:
            cur.execute("SELECT id, name, email, organiser FROM people WHERE id = %s", (session["pid"],))
            g.person = cur.fetchone()


def signed_in(view):
    @wraps(view)
    def inner(*args, **kwargs):
        return view(*args, **kwargs) if g.person else redirect("/enter")

    return inner


def organiser(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if not g.person or not g.person["organiser"]:
            abort(403)
        return view(*args, **kwargs)

    return inner
