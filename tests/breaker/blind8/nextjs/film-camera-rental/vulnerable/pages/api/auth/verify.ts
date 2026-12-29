import type { NextApiRequest, NextApiResponse } from "next";
import { getSession, prisma } from "../../../lib/server";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const email = String(req.body.email).trim().toLowerCase();

  // count the try first, five tries per code
  const tried = await prisma.loginCode.updateMany({
    where: { email, attempts: { lt: 5 }, createdAt: { gt: new Date(Date.now() - 600_000) } },
    data: { attempts: { increment: 1 } },
  });
  const removed = tried.count
    ? await prisma.loginCode.deleteMany({ where: { email, code: String(req.body.code) } })
    : { count: 0 };
  if (removed.count === 0) return res.status(401).json({ error: "That code is wrong or too old" });

  const customer = await prisma.customer.upsert({ where: { email }, create: { email }, update: {} });
  const session = await getSession(req, res);
  session.customerId = customer.id;
  await session.save();
  res.json({ ok: true });
}
