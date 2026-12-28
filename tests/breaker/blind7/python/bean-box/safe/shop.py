from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import CartLine, Coffee, db

shop = Blueprint("shop", __name__)


@shop.get("/")
def catalogue():
    return render_template("catalogue.html", coffees=Coffee.query.order_by(Coffee.name).all())


@shop.get("/cart")
@login_required
def cart():
    lines = CartLine.query.filter_by(customer_id=current_user.id).all()
    total = sum(line.unit_cents * line.bags for line in lines)
    return render_template("cart.html", lines=lines, total=total)


@shop.post("/cart/add")
@login_required
def add_to_cart():
    coffee = db.get_or_404(Coffee, request.form.get("coffee_id", type=int))
    line = CartLine(customer_id=current_user.id, coffee_id=coffee.id, bags=1)
    line.unit_cents = coffee.price_cents
    db.session.add(line)
    db.session.commit()
    return redirect(url_for("shop.cart"))


@shop.post("/cart/<int:line_id>")
@login_required
def change_bags(line_id):
    line = db.get_or_404(CartLine, line_id)
    if line.customer_id != current_user.id:
        abort(404)
    bags = request.form.get("bags", type=int)
    if bags is None or not 0 <= bags <= 20:
        abort(400)
    if bags == 0:
        db.session.delete(line)
    else:
        line.bags = bags
    db.session.commit()
    return redirect(url_for("shop.cart"))
