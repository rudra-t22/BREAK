import stripe
from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from models import CartLine, Order, db

checkout = Blueprint("checkout", __name__)


@checkout.post("/checkout")
@login_required
def start():
    lines = CartLine.query.filter_by(customer_id=current_user.id).all()
    total = sum(line.unit_cents * line.bags for line in lines)
    if total <= 0:
        flash("Your cart is empty.")
        return redirect(url_for("shop.cart"))

    order = Order(customer_id=current_user.id, total_cents=total)
    db.session.add(order)
    db.session.commit()

    base = current_app.config["BASE_URL"]
    session = stripe.checkout.Session.create(
        mode="payment",
        customer_email=current_user.email,
        line_items=[
            {
                "quantity": 1,
                "price_data": {
                    "currency": "usd",
                    "unit_amount": order.total_cents,
                    "product_data": {"name": f"Bean Box order {order.id}"},
                },
            }
        ],
        success_url=f"{base}/checkout/thanks?order={order.id}",
        cancel_url=f"{base}/cart",
    )
    order.stripe_session = session.id
    db.session.commit()
    return redirect(session.url, code=303)


@checkout.get("/checkout/thanks")
@login_required
def thanks():
    order = Order.query.filter_by(id=request.args.get("order", type=int), customer_id=current_user.id).first_or_404()
    if order.status != "paid" and order.stripe_session:
        session = stripe.checkout.Session.retrieve(order.stripe_session)
        if session.payment_status == "paid":
            order.status = "paid"
            CartLine.query.filter_by(customer_id=current_user.id).delete()
            db.session.commit()
    return render_template("thanks.html", order=order)
