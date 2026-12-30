import type { NextApiRequest, NextApiResponse } from "next";
import { getSession, prisma } from "../../../lib/server";

// the PayPal button calls this from onApprove
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { customerId } = await getSession(req, res);
  if (!customerId) return res.status(401).json({ error: "Log in first" });

  const paypalOrderId = String(req.body.orderID);
  const rental = await prisma.rental.findFirst({ where: { id: Number(req.body.rentalId), customerId } });
  if (!rental) return res.status(404).json({ error: "Rental not found" });

  await prisma.rental.update({ where: { id: rental.id }, data: { paid: true, paypalOrderId } });
  res.json({ ok: true });
}
