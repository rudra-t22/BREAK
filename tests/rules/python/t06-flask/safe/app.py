import stripe


@app.route("/webhook", methods=["POST"])
def stripe_webhook():
    event = stripe.Webhook.construct_event(
        request.data, request.headers["Stripe-Signature"], WEBHOOK_SECRET
    )
    return "ok"
