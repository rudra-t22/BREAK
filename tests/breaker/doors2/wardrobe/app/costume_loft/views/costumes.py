from flask import Blueprint, g, jsonify, request

from ..auth import crew_call
from ..errors import LoftError
from ..repository import rail
from ..validation import body_with, condition

bp = Blueprint("costumes", __name__)


@bp.route("", methods=["GET"])
def browse_rail():
    rows = rail.costumes_matching(request.args.get("size"), request.args.get("era"))
    return jsonify([{k: c[k] for k in ("id", "name", "size", "era")} for c in rows])


@bp.route("/<int:costume_id>", methods=["GET"])
def show_costume(costume_id):
    costume = rail.costumes.get(costume_id)
    if not costume:
        raise LoftError("Not on any rail", 404)
    return jsonify(costume)


@bp.route("", methods=["POST"])
@crew_call("wardrobe-master", "cutter")
def hang_costume():
    data = body_with("name", "size", "era")
    row = rail.add(
        rail.costumes,
        {
            "name": data["name"],
            "size": data["size"],
            "era": data["era"],
            "condition": "pristine",
            "added_by": g.performer["id"],
        },
    )
    return jsonify(row), 201


@bp.route("/<int:costume_id>/condition", methods=["PATCH"])
@crew_call("dresser", "wardrobe-master")
def mark_condition(costume_id):
    costume = rail.costumes.get(costume_id)
    if not costume:
        raise LoftError("Not on any rail", 404)
    costume["condition"] = condition(body_with("condition")["condition"])
    return jsonify(costume)
