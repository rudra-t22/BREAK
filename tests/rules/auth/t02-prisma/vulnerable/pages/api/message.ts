import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "../../lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const message = await prisma.message.findFirst({ where: { id: req.query.id as string } });
  res.json(message);
}
