import type { NextApiRequest, NextApiResponse } from "next";
import Stripe from "stripe";
import { getOwner } from "../../../lib/owner";
import prisma from "../../../lib/prisma";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY as string);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const owner = await getOwner(req, res);
  if (!owner) return res.status(401).end();

  const invoice = await prisma.invoice.findFirst({ where: { id: Number(req.body.invoiceId), ownerId: owner.id, paid: false } });
  if (!invoice) return res.status(404).json({ message: "Nothing to pay" });

  const checkout = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      { quantity: 1, price_data: { currency: "eur", unit_amount: invoice.amountCents, product_data: { name: "Vet visit" } } },
    ],
    metadata: { invoiceId: invoice.id },
    success_url: `${process.env.NEXTAUTH_URL}/invoices/thanks?invoice=${invoice.id}&session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${process.env.NEXTAUTH_URL}/`,
  });
  res.json({ url: checkout.url });
}
