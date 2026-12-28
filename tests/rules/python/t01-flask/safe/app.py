from flask import Blueprint, Flask, abort, render_template, session
from flask_login import current_user

app = Flask(__name__)
bp = Blueprint("back", __name__, url_prefix="/admin")


@bp.before_request
def only_admins():
    if not current_user.is_admin:
        abort(403)


@bp.route("/users")
def users():
    return render_template("admin.html")


@app.route("/admin")
@admin_required
def admin_panel():
    return render_template("admin.html")


@app.route("/admin/stats")
def stats():
    if not session.get("is_admin"):
        return "no", 403
    return "stats"


@app.route("/admin/login", methods=["POST"])
def admin_login():
    return "form"
