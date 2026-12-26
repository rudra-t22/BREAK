import type { NextApiRequest, NextApiResponse } from "next";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await auth(req, res);
  if (!session) return res.status(401).json({ error: "Unauthorized" });

  try {
    const promo = await prisma.singleUseCode.delete({ where: { code: String(req.body.code) } });
    await prisma.user.update({
      where: { id: session.user.id },
      data: { credits: { increment: promo.credits } },
    });
    res.status(200).json({ added: promo.credits });
  } catch {
    res.status(404).json({ error: "This code is invalid or was already used" });
  }
}
