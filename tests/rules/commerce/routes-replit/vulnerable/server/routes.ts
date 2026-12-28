import type { Express } from "express";
import Stripe from "stripe";
import { isAuthenticated } from "./replitAuth";
import { registerWebhook } from "./webhook";
import { storage } from "./storage";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function registerRoutes(app: Express) {
  registerWebhook(app);

  app.get("/api/payment-success", async (req, res) => {
    await storage.updateOrderStatus(String(req.query.orderId), "paid");
    res.redirect("/thanks");
  });

  app.post("/api/coupons/redeem", isAuthenticated, async (req, res) => {
    const coupon = await storage.getCoupon(req.body.code);
    if (!coupon || coupon.usedAt) return res.status(400).json({ message: "Not valid" });
    await storage.useCoupon(coupon.id);
    res.json({ discount: coupon.discount });
  });
}
