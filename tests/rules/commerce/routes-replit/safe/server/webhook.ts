import express, { type Express } from "express";
import Stripe from "stripe";
import { storage } from "./storage";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export function registerWebhook(app: Express) {
  app.post(
    "/api/stripe/webhook",
    express.raw({ type: "application/json" }),
    async (req, res) => {
      let event: Stripe.Event;
      try {
        const signature = req.headers["stripe-signature"] as string;
        event = stripe.webhooks.constructEvent(req.body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
      } catch {
        return res.status(400).send("Bad signature");
      }
      if (event.type === "checkout.session.completed") {
        await storage.updateOrder(event.data.object.metadata!.orderId, { status: "paid" });
      }
      res.json({ received: true });
    },
  );
}
