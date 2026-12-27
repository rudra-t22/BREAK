import stripe from "../../lib/stripe";

export default async function handler(req, res) {
  const { token, price: amount } = req.body;
  const charge = await stripe.charges.create({
    amount: req.body.amount,
    currency: "usd",
    source: token,
  });
  res.json({ id: charge.id });
}
