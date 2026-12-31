from flask import Blueprint, abort, g, jsonify, request

from helpdesk.auth import login_or_guest, login_required
from helpdesk.extensions import db
from helpdesk.models import Comment, Ticket

bp = Blueprint("tickets", __name__)


def visible_ticket(ticket_id: int) -> Ticket:
    ticket = db.get_or_404(Ticket, ticket_id)
    if g.user.role == "customer" and ticket.requester_id != g.user.id:
        abort(404)
    return ticket


@bp.get("/")
@login_required
def mine():
    rows = Ticket.query.filter_by(requester_id=g.user.id).all()
    return jsonify([t.as_dict() for t in rows])


@bp.post("/")
@login_or_guest
def open_ticket():
    data = request.get_json(force=True)
    ticket = Ticket(
        requester_id=g.user.id if g.user else None,
        subject=data["subject"][:200],
        body=data["body"],
    )
    db.session.add(ticket)
    db.session.commit()
    return jsonify(ticket.as_dict()), 201


@bp.get("/<int:ticket_id>")
@login_required
def detail(ticket_id):
    ticket = visible_ticket(ticket_id)
    comments = Comment.query.filter_by(ticket_id=ticket.id, internal=False).all()
    return jsonify(ticket=ticket.as_dict(), comments=[c.body for c in comments])


@bp.post("/<int:ticket_id>/comments")
def reply(ticket_id):
    ticket = db.get_or_404(Ticket, ticket_id)
    data = request.get_json(force=True)
    author = g.user.id if g.user else None
    db.session.add(Comment(ticket_id=ticket.id, author_id=author, body=data["body"]))
    db.session.commit()
    return "", 201
