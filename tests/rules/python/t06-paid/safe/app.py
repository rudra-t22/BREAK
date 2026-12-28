import stripe
from flask import Flask
from flask_login import current_user, login_required

app = Flask(__name__)


@app.post("/orders/<int:order_id>/done")
@login_required
def done(order_id):
    order = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    session = stripe.checkout.Session.retrieve(order.session_id)
    if session.payment_status == "paid":
        order.status = "paid"
    db.session.commit()
    return "ok"


@app.post("/admin/orders/<int:order_id>/paid")
@admin_required
def mark_paid(order_id):
    order = Order.query.get_or_404(order_id)
    order.status = "paid"
    db.session.commit()
    return "ok"


@app.post("/tasks/<int:task_id>/done")
@login_required
def finish(task_id):
    task = Task.query.filter_by(id=task_id, user_id=current_user.id).first_or_404()
    task.status = "completed"
    db.session.commit()
    return "ok"
