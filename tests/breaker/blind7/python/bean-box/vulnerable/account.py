from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from models import Customer, GiftCard, db

account = Blueprint("account", __name__)


@account.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"].strip().lower()
        customer = Customer.query.filter_by(email=email).first()
        if request.form.get("new") and customer is None and len(request.form["password"]) >= 10:
            customer = Customer(email=email)
            customer.set_password(request.form["password"])
            db.session.add(customer)
            db.session.commit()
        if customer and customer.check_password(request.form["password"]):
            login_user(customer)
            return redirect(url_for("shop.catalogue"))
        flash("That didn't work. Check your email and password.")
    return render_template("login.html")


@account.post("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("shop.catalogue"))


@account.post("/gift-card")
@login_required
def redeem_gift_card():
    card = db.session.get(GiftCard, request.form["code"].strip().upper())
    if card is None or card.redeemed:
        flash("This gift card can't be used.")
        return redirect(url_for("shop.cart"))
    card.redeemed = True
    current_user.store_credit = current_user.store_credit + card.value_cents
    db.session.commit()
    flash("Gift card added to your store credit.")
    return redirect(url_for("shop.cart"))
