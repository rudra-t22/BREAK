import { createHmac, timingSafeEqual } from "node:crypto";
import express, { Router } from "express";
import { credits, firings, members } from "../data/db";

export const billingRouter = Router();

const secret = process.env.PAYMENT_HOOK_SECRET ?? "FAKE-not-a-key";

function genuine(raw: Buffer, header: string): boolean {
  const wanted = Buffer.from(createHmac("sha256", secret).update(raw).digest("hex"));
  const got = Buffer.from(header);
  return got.length === wanted.length && timingSafeEqual(got, wanted);
}

billingRouter.post("/payments/webhook", express.raw({ type: "*/*" }), (req, res) => {
  const signature = String(req.headers["x-payment-signature"] ?? "");
  if (!genuine(req.body as Buffer, signature)) return res.status(400).send("bad signature");
  const event = JSON.parse((req.body as Buffer).toString("utf8"));
  if (event.type === "topup.succeeded") {
    const current = credits.get(event.memberId) ?? 0;
    credits.set(event.memberId, current + event.credits);
  }
  res.json({ received: true });
});

billingRouter.get("/reports/usage", (_req, res) => {
  const rows = [...members.values()].map((m) => ({
    email: m.email,
    credits: credits.get(m.id) ?? 0,
    firings: [...firings.values()].filter((f) => f.ownerId === m.id).length,
  }));
  res.json(rows);
});
