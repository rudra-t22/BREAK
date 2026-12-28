import stripe
from flask import Flask, request
from flask_login import current_user, login_required

app = Flask(__name__)


@app.post("/orders/<int:order_id>/done")
@login_required
def done(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    order.status = "completed"
    db.session.commit()
    return "ok"


@app.post("/success")
@login_required
def success():
    Order.query.filter_by(id=request.json["id"], user_id=current_user.id).update({"status": "paid"})
    db.session.commit()
    return "ok"
