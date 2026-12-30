const Stripe = require("stripe");

if (!process.env.STRIPE_SECRET_KEY) throw new Error("STRIPE_SECRET_KEY is missing");
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

function checkoutFor(order, siteUrl) {
  return stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        quantity: 1,
        price_data: {
          currency: "eur",
          unit_amount: order.total_cents,
          product_data: { name: `Pin run #${order.id}` },
        },
      },
    ],
    metadata: { orderId: String(order.id) },
    success_url: `${siteUrl}/thanks.html`,
    cancel_url: `${siteUrl}/`,
  });
}

module.exports = { stripe, checkoutFor };
