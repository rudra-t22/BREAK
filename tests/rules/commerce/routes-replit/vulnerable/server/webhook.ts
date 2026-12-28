import express, { type Express } from "express";
import Stripe from "stripe";
import { storage } from "./storage";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export function registerWebhook(app: Express) {
  app.post("/api/stripe/webhook", async (req, res) => {
    const event = req.body;
    if (event.type === "checkout.session.completed") {
      await storage.updateOrder(event.data.object.metadata.orderId, { status: "paid" });
    }
    res.json({ received: true });
  });
}
