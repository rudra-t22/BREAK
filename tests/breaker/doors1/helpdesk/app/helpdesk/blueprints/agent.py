from flask import Blueprint, abort, g, jsonify, request

from helpdesk.auth import login_required
from helpdesk.extensions import db
from helpdesk.models import Comment, Ticket

bp = Blueprint("agent", __name__)

STAFF = ("agent", "admin")


@bp.before_request
def staff_gate():
    if g.user is None:
        abort(401)
    if g.user.role not in STAFF:
        abort(403)


@bp.get("/queue")
def queue():
    rows = Ticket.query.filter_by(status="open").order_by(Ticket.opened_at).all()
    return jsonify([t.as_dict() for t in rows])


@bp.post("/tickets/<int:ticket_id>/assign")
def assign(ticket_id):
    ticket = db.get_or_404(Ticket, ticket_id)
    ticket.assignee_id = g.user.id
    db.session.commit()
    return jsonify(ticket.as_dict())


@bp.post("/tickets/<int:ticket_id>/notes")
def internal_note(ticket_id):
    body = request.get_json(force=True)["body"]
    db.session.add(Comment(ticket_id=ticket_id, author_id=g.user.id, body=body, internal=True))
    db.session.commit()
    return "", 201
