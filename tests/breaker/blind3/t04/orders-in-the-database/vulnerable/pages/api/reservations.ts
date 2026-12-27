import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { roomId, email, checkIn, checkOut, pricePerNight } = req.body;

  const nights = Math.ceil((Date.parse(checkOut) - Date.parse(checkIn)) / 86_400_000);
  if (!(nights >= 1)) return res.status(400).json({ error: "Check-out must be after check-in" });

  const reservation = await prisma.reservation.create({
    data: {
      roomId,
      email,
      checkIn: new Date(checkIn),
      checkOut: new Date(checkOut),
      amountDue: nights * pricePerNight,
    },
  });
  res.status(201).json({ id: reservation.id });
}
