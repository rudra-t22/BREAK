import type { Express } from "express";
import Stripe from "stripe";
import { isAuthenticated } from "./replitAuth";
import { registerWebhook } from "./webhook";
import { storage } from "./storage";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function registerRoutes(app: Express) {
  registerWebhook(app);

  app.get("/api/payment-success", async (req, res) => {
    const session = await stripe.checkout.sessions.retrieve(String(req.query.session_id));
    if (session.payment_status !== "paid") return res.redirect("/cart");
    await storage.updateOrderStatus(session.metadata!.orderId, "paid");
    res.redirect("/thanks");
  });

  app.post("/api/orders/:id/cancel", isAuthenticated, async (req, res) => {
    const order = await storage.getOrder(req.params.id);
    if (order.userId !== req.user!.id) return res.sendStatus(404);
    await storage.updateOrderStatus(order.id, "cancelled");
    res.json({ ok: true });
  });

  app.post("/api/coupons/redeem", isAuthenticated, async (req, res) => {
    const coupon = await storage.getCoupon(req.body.code);
    const used = coupon && (await storage.useCoupon(coupon.id));
    if (!used) return res.status(400).json({ message: "Not valid" });
    res.json({ discount: coupon.discount });
  });
}
