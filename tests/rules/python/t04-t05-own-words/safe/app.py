from flask import Blueprint, abort, request
from flask_login import current_user, login_required

bakery = Blueprint("bakery", __name__)


@bakery.post("/basket")
@login_required
def put_in_basket():
    cake = Cake.query.get_or_404(request.form["cake"])
    entry = BasketEntry(user_id=current_user.id, cake_id=cake.id)
    entry.price_each = cake.price
    db.session.add(entry)
    db.session.commit()
    return "ok"


@bakery.post("/basket/<int:entry_id>/slices")
@login_required
def more_slices(entry_id):
    entry = BasketEntry.query.filter_by(id=entry_id, user_id=current_user.id).first_or_404()
    slices = int(request.json["slices"])
    if not 1 <= slices <= 12:
        abort(400)
    entry.slices = slices
    db.session.commit()
    return "ok"


@bakery.get("/basket")
@login_required
def basket():
    entries = BasketEntry.query.filter_by(user_id=current_user.id)
    return {"total": sum(e.price_each * e.slices for e in entries)}


@bakery.post("/seller/cakes/<int:cake_id>")
@seller_required
def set_price(cake_id):
    cake = Cake.query.get_or_404(cake_id)
    cake.price_each = float(request.form["price"])
    db.session.commit()
    return "ok"
