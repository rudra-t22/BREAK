import stripe
from flask import Blueprint, abort, redirect, render_template, request, url_for

from shop.clients import store
from shop.helpers import current_uid, requires_customer
from shop.settings import BASE_URL

blueprint = Blueprint("checkout", __name__, url_prefix="/checkout")


@blueprint.route("", methods=["POST"])
@requires_customer
def start():
    print_id = request.form.get("print_id", type=int)
    copies = request.form.get("copies", default=1, type=int)
    rows = store.table("prints").select("*").eq("id", print_id).eq("listed", True).execute().data
    if not rows:
        abort(404)
    item = rows[0]
    unit = item["price_pence"]
    if not 1 <= copies <= 20:
        abort(400)
    order = (
        store.table("orders")
        .insert(
            {
                "customer_id": current_uid(),
                "print_id": item["id"],
                "copies": copies,
                "total_pence": unit * copies,
            }
        )
        .execute()
        .data[0]
    )
    pay = stripe.checkout.Session.create(
        mode="payment",
        client_reference_id=order["id"],
        line_items=[
            {
                "quantity": 1,
                "price_data": {
                    "currency": "gbp",
                    "unit_amount": order["total_pence"],
                    "product_data": {"name": item["title"]},
                },
            }
        ],
        success_url=f"{BASE_URL}/checkout/done?order={order['id']}&session_id={{CHECKOUT_SESSION_ID}}",
        cancel_url=f"{BASE_URL}/",
    )
    store.table("orders").update({"stripe_session": pay.id}).eq("id", order["id"]).execute()
    return redirect(pay.url, code=303)


@blueprint.route("/done")
@requires_customer
def done():
    session_id = request.args.get("session_id", "")
    try:
        paid = stripe.checkout.Session.retrieve(session_id)
    except stripe.InvalidRequestError:
        return render_template("artwork.html", error="Payment not found."), 400
    if paid.payment_status == "paid":
        store.table("orders").update({"status": "paid"}).eq("id", paid.client_reference_id).eq(
            "stripe_session", paid.id
        ).eq("total_pence", paid.amount_total).eq("customer_id", current_uid()).execute()
    return redirect(url_for("catalog.my_orders"))
