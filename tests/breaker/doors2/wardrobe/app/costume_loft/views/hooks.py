import hashlib
import hmac

from flask import Blueprint, current_app, jsonify, request

from ..errors import LoftError
from ..repository import rail

bp = Blueprint("hooks", __name__)


def verify_box_office(raw: bytes) -> None:
    secret = current_app.config["TICKETING_SECRET"].encode()
    wanted = hmac.new(secret, raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(wanted, request.headers.get("X-BoxOffice-Signature", "")):
        raise LoftError("Signature mismatch", 401)


@bp.post("/tickets")
def ticket_sales():
    verify_box_office(request.get_data())
    event = request.get_json(silent=True) or {}
    rail.sales.append({"show": event.get("show"), "seats": event.get("seats", 0)})
    return jsonify(ok=True)
