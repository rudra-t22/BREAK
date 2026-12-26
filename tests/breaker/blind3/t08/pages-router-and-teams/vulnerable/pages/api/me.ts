import type { NextApiRequest, NextApiResponse } from "next";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await auth(req, res);
  if (!session) return res.status(401).json({ error: "Unauthorized" });

  if (req.method === "PUT") {
    const updated = await prisma.user.update({
      where: { id: session.user.id },
      data: { ...req.body, updatedAt: new Date() },
    });
    return res.json({ id: updated.id });
  }
  res.json(await prisma.user.findUnique({ where: { id: session.user.id }, select: { name: true, email: true } }));
}
