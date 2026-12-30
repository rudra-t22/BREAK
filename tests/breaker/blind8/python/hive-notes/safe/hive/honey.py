from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from .models import Honey, JarOrder, db

bp = Blueprint("honey", __name__)


@bp.get("/")
def shelf():
    return render_template("honey.html", jars=Honey.query.order_by(Honey.label).all())


@bp.post("/")
@login_required
def sell():
    price = request.form.get("price_cents", type=int)
    if not price or price < 50:
        abort(400)
    db.session.add(
        Honey(
            label=request.form["label"][:80],
            story=request.form.get("story", "")[:2000],
            price_cents=price,
            seller_id=current_user.id,
        )
    )
    db.session.commit()
    return redirect(url_for("honey.shelf"))


@bp.post("/<int:honey_id>/order")
@login_required
def order(honey_id):
    honey = db.get_or_404(Honey, honey_id)
    jars = request.form.get("jars", default=1, type=int)
    if not 1 <= jars <= 48:
        abort(400, "Between 1 and 48 jars, please")
    line = JarOrder(
        buyer_id=current_user.id, honey_id=honey.id, jars=jars, total_cents=honey.price_cents * jars
    )
    db.session.add(line)
    db.session.commit()
    return render_template("ordered.html", order=line, honey=honey)
