from flask import Blueprint, g, jsonify

from ..auth import backstage
from ..errors import LoftError
from ..repository import rail
from ..validation import body_with, iso_date

bp = Blueprint("fittings", __name__)


@bp.post("")
@backstage
def book_fitting():
    data = body_with("costume_id", "day")
    if data["costume_id"] not in rail.costumes:
        raise LoftError("Unknown costume", 404)
    row = rail.add(
        rail.fittings,
        {
            "costume_id": data["costume_id"],
            "day": iso_date(data["day"]),
            "performer_id": g.performer["id"],
        },
    )
    return jsonify(row), 201


@bp.get("")
@backstage
def my_fittings():
    return jsonify(rail.fittings_for(g.performer["id"]))


@bp.delete("/<int:fitting_id>")
@backstage
def cancel_fitting(fitting_id):
    fitting = rail.fittings.get(fitting_id)
    if not fitting:
        raise LoftError("No such fitting", 404)
    mine = fitting["performer_id"] == g.performer["id"]
    if not mine and "wardrobe-master" not in g.performer["crew"]:
        raise LoftError("Not your fitting", 403)
    del rail.fittings[fitting_id]
    return "", 204
