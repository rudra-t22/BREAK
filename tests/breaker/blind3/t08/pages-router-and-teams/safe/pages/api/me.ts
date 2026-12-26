import type { NextApiRequest, NextApiResponse } from "next";
import pick from "lodash/pick";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await auth(req, res);
  if (!session) return res.status(401).json({ error: "Unauthorized" });

  const updated = await prisma.user.update({
    where: { id: session.user.id },
    data: { ...pick(req.body, ["name", "image", "locale"]), updatedAt: new Date() },
  });
  res.json({ id: updated.id });
}
