from functools import wraps

from flask import Flask, abort, jsonify
from flask_login import current_user, login_required

app = Flask(__name__)


def admin_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if not current_user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return inner


@app.route("/admin/stats")
@login_required
@admin_required
def stats():
    return jsonify([u.to_dict() for u in User.query.all()])


@app.route("/admin/extra")
@login_required
def extra():
    check_access(current_user)
    return jsonify([])


@app.route("/names")
def names():
    return jsonify(User.query.with_entities(User.username).all())


@app.route("/nightly-mail")
def nightly():
    for user in User.query.all():
        send_digest(user.email)
    return "ok"
