import type { NextApiRequest, NextApiResponse } from "next";
import { getSession, prisma } from "../../../lib/server";

const PAYPAL = "https://api-m.paypal.com";

async function capture(orderId: string) {
  const login = Buffer.from(`${process.env.NEXT_PUBLIC_PAYPAL_CLIENT_ID}:${process.env.PAYPAL_CLIENT_SECRET}`);
  const token = await fetch(`${PAYPAL}/v1/oauth2/token`, {
    method: "POST",
    headers: { Authorization: `Basic ${login.toString("base64")}` },
    body: new URLSearchParams({ grant_type: "client_credentials" }),
  }).then((r) => r.json());
  const res = await fetch(`${PAYPAL}/v2/checkout/orders/${encodeURIComponent(orderId)}/capture`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token.access_token}`, "Content-Type": "application/json" },
  });
  if (!res.ok) return null;
  return (await res.json()).purchase_units?.[0]?.payments?.captures?.[0] ?? null;
}

// the PayPal button calls this from onApprove
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { customerId } = await getSession(req, res);
  if (!customerId) return res.status(401).json({ error: "Log in first" });

  const paypalOrderId = String(req.body.orderID);
  const rental = await prisma.rental.findFirst({ where: { id: Number(req.body.rentalId), customerId } });
  if (!rental) return res.status(404).json({ error: "Rental not found" });

  const payment = await capture(paypalOrderId);
  const expected = (rental.totalCents / 100).toFixed(2);
  if (payment?.status !== "COMPLETED" || payment.amount.currency_code !== "EUR" || payment.amount.value !== expected) {
    return res.status(402).json({ error: "The payment did not come through" });
  }
  await prisma.rental.update({ where: { id: rental.id }, data: { paid: true, paypalOrderId } });
  res.json({ ok: true });
}
