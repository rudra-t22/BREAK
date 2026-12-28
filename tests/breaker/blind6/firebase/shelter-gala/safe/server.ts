import express from "express";
import Stripe from "stripe";
import { initializeApp } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";
import { createServer as createViteServer } from "vite";

initializeApp();
const app = express();
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

const PRICES: Record<string, number> = { "Standard seat": 40, "Patron table": 400 };

app.post("/api/stripe-webhook", express.raw({ type: "application/json" }), async (req, res) => {
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(
      req.body,
      req.headers["stripe-signature"] as string,
      process.env.STRIPE_WEBHOOK_SECRET!,
    );
  } catch {
    return res.status(400).send("Invalid signature");
  }
  if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
    await getFirestore().collection("tickets").doc(event.data.object.metadata!.ticketId).update({ status: "paid" });
  }
  res.json({ received: true });
});

app.use(express.json());

app.post("/api/create-checkout-session", async (req, res) => {
  const ticketId = String(req.body.ticketId);
  const ticket = await getFirestore().collection("tickets").doc(ticketId).get();
  const ticketName: string = ticket.data()?.name ?? "";
  if (!Object.hasOwn(PRICES, ticketName)) return res.status(400).end();
  const price = PRICES[ticketName];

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
    success_url: `${process.env.APP_URL}/?thanks=1`,
    cancel_url: process.env.APP_URL,
    metadata: { ticketId },
  });

  res.json({ url: session.url });
});

const vite = await createViteServer({ server: { middlewareMode: true }, appType: "spa" });
app.use(vite.middlewares);
app.listen(3000, "0.0.0.0");
