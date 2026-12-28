import stripe


@app.route("/checkout", methods=["POST"])
def checkout():
    data = request.get_json()
    price = data["price"]
    quantity = int(data.get("quantity", 1))
    stripe.PaymentIntent.create(
        amount=price,
        currency="usd",
    )
    stripe.checkout.Session.create(
        line_items=[{"price": "price_123", "quantity": quantity}],
    )
    return "ok"
