import stripe


@app.route("/webhook", methods=["POST"])
def stripe_webhook():
    event = request.get_json()
    if event["type"] == "checkout.session.completed":
        mark_paid(event["data"]["object"]["id"])
    return "ok"
