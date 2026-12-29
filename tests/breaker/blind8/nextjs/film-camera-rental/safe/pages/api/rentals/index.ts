import type { NextApiRequest, NextApiResponse } from "next";
import { getSession, prisma } from "../../../lib/server";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { customerId } = await getSession(req, res);
  if (!customerId) return res.status(401).json({ error: "Log in first" });

  const { cameraId, days } = req.body;
  if (!Number.isInteger(days) || days < 1 || days > 28) {
    return res.status(400).json({ error: "Rent for 1 to 28 days" });
  }
  const camera = await prisma.camera.findUnique({ where: { id: Number(cameraId) } });
  if (!camera) return res.status(404).json({ error: "Camera not found" });

  // a week costs the same as five days
  const billedDays = days - Math.floor(days / 7) * 2;
  const totalCents = camera.dayCents * billedDays;
  const rental = await prisma.rental.create({ data: { cameraId: camera.id, customerId, days, totalCents } });
  res.status(201).json({ id: rental.id, totalCents: rental.totalCents });
}
