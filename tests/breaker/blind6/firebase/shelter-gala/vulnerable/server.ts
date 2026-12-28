import express from "express";
import Stripe from "stripe";
import { createServer as createViteServer } from "vite";

const app = express();
app.use(express.json());
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

app.post("/api/create-checkout-session", async (req, res) => {
  const { ticketId, ticketName, price } = req.body;

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: ticketName },
          unit_amount: price * 100,
        },
        quantity: 1,
      },
    ],
    success_url: `${process.env.APP_URL}/?ticket=${ticketId}&paid=1`,
    cancel_url: process.env.APP_URL,
    metadata: { ticketId },
  });

  res.json({ url: session.url });
});

const vite = await createViteServer({ server: { middlewareMode: true }, appType: "spa" });
app.use(vite.middlewares);
app.listen(3000, "0.0.0.0");
