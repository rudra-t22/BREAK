from functools import wraps

from flask import abort
from flask_login import LoginManager, UserMixin, current_user, login_required

from board.pg import query

login_manager = LoginManager()
login_manager.login_view = "account.enter"


class Neighbour(UserMixin):
    def __init__(self, row):
        self.id = row["id"]
        self.handle = row["handle"]
        self.rank = row["rank"]


@login_manager.user_loader
def load_neighbour(neighbour_id):
    row = query("select * from neighbours where id = %s", (int(neighbour_id),), one=True)
    return Neighbour(row) if row else None


def wardens_only(view):
    @login_required
    @wraps(view)
    def inner(*args, **kwargs):
        if current_user.rank != "warden":
            abort(403)
        return view(*args, **kwargs)

    return inner
