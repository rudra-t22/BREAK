import type { NextApiRequest, NextApiResponse } from "next";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await auth(req, res);
  if (!session) return res.status(401).json({ error: "Unauthorized" });

  const promo = await prisma.promoCode.findFirst({ where: { code: req.body.code, active: true } });
  if (!promo) return res.status(404).json({ error: "Invalid promo code" });

  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: { credits: { increment: promo.credits } },
  });
  res.status(200).json({ credits: user.credits });
}
