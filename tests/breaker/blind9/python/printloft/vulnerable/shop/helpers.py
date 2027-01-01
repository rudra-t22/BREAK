from functools import wraps

from flask import redirect, session, url_for


def requires_customer(fn):
    @wraps(fn)
    def inner(*args, **kwargs):
        if "uid" not in session:
            return redirect(url_for("account.login"))
        return fn(*args, **kwargs)

    return inner


def current_uid():
    return session["uid"]
