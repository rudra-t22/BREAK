from flask import Blueprint, abort, g, jsonify, request, session

from helpdesk.auth import load_user, login_required
from helpdesk.extensions import db
from helpdesk.models import User

bp = Blueprint("session", __name__)
bp.before_app_request(load_user)


@bp.post("/register")
def register():
    data = request.get_json(force=True)
    if User.query.filter_by(email=data["email"]).first():
        abort(409)
    user = User(email=data["email"], role="customer")
    user.set_password(data["password"])
    db.session.add(user)
    db.session.commit()
    session["uid"] = user.id
    return jsonify(id=user.id), 201


@bp.post("/login")
def login():
    data = request.get_json(force=True)
    user = User.query.filter_by(email=data.get("email")).first()
    if user is None or not user.check_password(data.get("password", "")):
        abort(401)
    session.clear()
    session["uid"] = user.id
    return jsonify(ok=True)


@bp.post("/logout")
def logout():
    session.clear()
    return "", 204


@bp.put("/account/password")
@login_required
def change_password():
    data = request.get_json(force=True)
    if not g.user.check_password(data.get("current", "")):
        abort(403)
    g.user.set_password(data["new"])
    db.session.commit()
    return "", 204
