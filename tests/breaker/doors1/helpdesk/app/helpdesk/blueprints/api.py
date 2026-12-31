from flask import Blueprint, jsonify, request

from helpdesk.auth import require_api_key
from helpdesk.extensions import db
from helpdesk.models import Ticket, User

bp = Blueprint("api", __name__)
bp.before_request(require_api_key)


@bp.route("/tickets", methods=["GET", "POST"])
def tickets():
    if request.method == "POST":
        data = request.get_json(force=True)
        requester = User.query.filter_by(email=data["from"]).first()
        ticket = Ticket(
            requester_id=requester.id if requester else None,
            subject=data["subject"],
            body=data["body"],
        )
        db.session.add(ticket)
        db.session.commit()
        return jsonify(ticket.as_dict()), 201
    return jsonify([t.as_dict() for t in Ticket.query.all()])


@bp.get("/tickets/<int:ticket_id>")
def ticket(ticket_id):
    return jsonify(db.get_or_404(Ticket, ticket_id).as_dict())
