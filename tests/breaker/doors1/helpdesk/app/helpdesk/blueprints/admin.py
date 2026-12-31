import hashlib
import secrets

from flask import Blueprint, jsonify, request

from helpdesk.auth import login_required, roles_accepted
from helpdesk.extensions import db
from helpdesk.models import ApiKey, Ticket, User

bp = Blueprint("admin", __name__)


@bp.get("/users")
@roles_accepted("admin")
def users():
    return jsonify([{"id": u.id, "email": u.email, "role": u.role} for u in User.query.all()])


@bp.patch("/users/<int:user_id>")
@login_required
def edit_user(user_id):
    user = db.get_or_404(User, user_id)
    data = request.get_json(force=True)
    if "role" in data:
        user.role = data["role"]
    if "active" in data:
        user.active = bool(data["active"])
    db.session.commit()
    return "", 204


@bp.post("/api-keys")
@roles_accepted("admin")
def mint_key():
    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    db.session.add(ApiKey(label=request.get_json(force=True)["label"], digest=digest))
    db.session.commit()
    return jsonify(key=raw), 201


@bp.delete("/tickets/<int:ticket_id>")
@roles_accepted("admin", "agent")
def purge_ticket(ticket_id):
    db.session.delete(db.get_or_404(Ticket, ticket_id))
    db.session.commit()
    return "", 204
