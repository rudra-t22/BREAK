import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";

const encode = (value: string) => value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const user = await prisma.user.findUnique({
    where: { username: String(req.query.username) },
    select: { displayName: true, tagline: true },
  });
  if (!user) return res.status(404).end();

  const title = encode(user.displayName);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<html><head><title>${title}</title></head><body><p>${encode(user.tagline ?? "")}</p></body></html>`);
}
