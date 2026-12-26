import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";
import { withAdmin } from "@/lib/with-admin";

async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === "GET") {
    return res.status(200).json(await prisma.coupon.findMany());
  }
  const { code, percentOff, expiresAt } = req.body;
  const coupon = await prisma.coupon.create({
    data: { code, percentOff, expiresAt: new Date(expiresAt) },
  });
  return res.status(201).json(coupon);
}

export default withAdmin(handler);
