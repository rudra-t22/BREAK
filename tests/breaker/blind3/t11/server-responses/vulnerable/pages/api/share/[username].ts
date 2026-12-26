import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const user = await prisma.user.findUnique({
    where: { username: String(req.query.username) },
    select: { displayName: true, tagline: true },
  });
  if (!user) return res.status(404).end();

  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<html><head><title>${user.displayName}</title></head><body><p>${user.tagline}</p></body></html>`);
}
