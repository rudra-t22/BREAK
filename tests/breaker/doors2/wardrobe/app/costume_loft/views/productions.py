from flask import Blueprint, g, jsonify

from ..auth import backstage
from ..errors import LoftError
from ..repository import rail
from ..validation import body_with

bp = Blueprint("productions", __name__)


def require_company(production_id):
    if not rail.company_has(production_id, g.performer["id"]):
        raise LoftError("You are not in this company", 403)


@bp.get("/<int:production_id>/plot")
@backstage
def costume_plot(production_id):
    require_company(production_id)
    return jsonify(rail.plots.get(production_id, []))


@backstage
@bp.post("/<int:production_id>/plot")
def add_plot_line(production_id):
    data = body_with("scene", "character", "costume_id")
    line = {
        "scene": data["scene"],
        "character": data["character"],
        "costume_id": data["costume_id"],
    }
    rail.plots.setdefault(production_id, []).append(line)
    return jsonify(line), 201
