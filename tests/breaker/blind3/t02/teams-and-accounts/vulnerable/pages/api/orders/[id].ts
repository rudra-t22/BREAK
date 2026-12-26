import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { id } = req.query;

  const order = await prisma.order.findUnique({
    where: { id: Number(id) },
    include: { items: true, shippingAddress: true },
  });

  if (!order) return res.status(404).json({ message: "Order not found" });
  res.status(200).json(order);
}
