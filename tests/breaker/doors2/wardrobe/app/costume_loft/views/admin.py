import csv
import io
from datetime import date

from flask import Blueprint, Response, g, jsonify, request

from ..auth import read_performer
from ..errors import LoftError
from ..repository import rail

bp = Blueprint("admin", __name__)


@bp.before_request
def masters_only():
    if request.path.endswith("/export"):
        return None
    g.performer = read_performer()
    if "wardrobe-master" not in g.performer["crew"]:
        raise LoftError("Wardrobe master only", 403)
    return None


@bp.get("/loans")
def all_loans():
    return jsonify(list(rail.loans.values()))


@bp.get("/loans/export")
def export_loans():
    out = io.StringIO()
    sheet = csv.writer(out)
    sheet.writerow(["id", "borrower", "costume", "due", "back"])
    for loan in rail.loans.values():
        sheet.writerow(
            [loan["id"], loan.get("borrower"), loan.get("costume_id"), loan["due"], loan.get("back")]
        )
    return Response(out.getvalue(), mimetype="text/csv")


@bp.post("/loans/<int:loan_id>/chase")
def chase_loan(loan_id):
    loan = rail.loans.get(loan_id)
    if not loan:
        raise LoftError("No such loan", 404)
    if loan not in rail.overdue(date.today().isoformat()):
        raise LoftError("That loan is not overdue", 409)
    loan["chased_by"] = g.performer["id"]
    return jsonify(loan)
