import os

import stripe
from flask import Flask, jsonify, request
from flask_login import LoginManager, current_user, login_required, login_user
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from models import Coupon, CouponUse, Item, Order, User, db

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///bakery.db")
db.init_app(app)
login_manager = LoginManager(app)
stripe.api_key = os.environ.get("STRIPE_SECRET_KEY")


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.post("/api/register")
def register():
    data = request.get_json()
    user = User(email=data["email"], password_hash=generate_password_hash(data["password"]))
    db.session.add(user)
    db.session.commit()
    login_user(user)
    return jsonify(id=user.id), 201


@app.post("/api/login")
def login():
    data = request.get_json()
    user = User.query.filter_by(email=data["email"]).first()
    if not user or not check_password_hash(user.password_hash, data["password"]):
        return jsonify(error="Invalid login"), 401
    login_user(user)
    return jsonify(id=user.id)


@app.get("/api/items")
def items():
    return jsonify([{"id": i.id, "name": i.name, "price": i.price_cents} for i in Item.query.all()])


@app.post("/api/cart/checkout")
@login_required
def checkout():
    data = request.get_json()
    item = Item.query.get_or_404(data["item_id"])
    quantity = int(data.get("quantity", 1))
    if quantity < 1 or quantity > 50:
        return jsonify(error="Quantity must be between 1 and 50"), 400
    order = Order(user_id=current_user.id, item_id=item.id, quantity=quantity, status="pending")
    db.session.add(order)
    db.session.commit()
    intent = stripe.PaymentIntent.create(
        amount=item.price_cents * quantity, currency="usd", metadata={"order": order.id}
    )
    order.payment_intent = intent.id
    db.session.commit()
    return jsonify(client_secret=intent.client_secret, order_id=order.id)


@app.post("/api/cart/preorder")
@login_required
def preorder():
    data = request.get_json()
    item = Item.query.get_or_404(data["item_id"])
    quantity = int(data["quantity"])
    if quantity <= 0 or quantity > 50:
        return jsonify(error="Invalid quantity"), 400
    current_user.tab_cents += item.price_cents * quantity
    db.session.commit()
    return jsonify(tab=current_user.tab_cents)


@app.post("/api/orders/<int:order_id>/complete")
@login_required
def complete_order(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    intent = stripe.PaymentIntent.retrieve(order.payment_intent)
    if intent.status != "succeeded":
        return jsonify(error="Payment not completed"), 402
    order.status = "paid"
    db.session.commit()
    return jsonify(status=order.status)


@app.post("/api/coupons/apply")
@login_required
def apply_coupon():
    coupon = Coupon.query.filter_by(code=request.get_json()["code"]).first_or_404()
    db.session.add(CouponUse(coupon_id=coupon.id, user_id=current_user.id))
    try:
        db.session.flush()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="Coupon already used"), 400
    User.query.filter_by(id=current_user.id).update({User.credit_cents: User.credit_cents + coupon.value_cents})
    db.session.commit()
    return jsonify(credit=current_user.credit_cents)


@app.get("/api/admin/orders")
@login_required
def admin_orders():
    if not current_user.is_admin:
        return jsonify(error="Forbidden"), 403
    return jsonify([{"id": o.id, "user": o.user_id, "status": o.status} for o in Order.query.all()])
