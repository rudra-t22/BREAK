import stripe

PRICES = {"mug": 1200}


@app.route("/checkout", methods=["POST"])
def checkout():
    data = request.get_json()
    quantity = int(data["quantity"])
    if quantity < 1:
        return "no", 400
    price = PRICES[data["product_id"]]
    stripe.PaymentIntent.create(amount=price * quantity, currency="usd")
    return "ok"
