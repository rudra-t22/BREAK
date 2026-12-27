import type { NextApiRequest, NextApiResponse } from "next";
import { prisma } from "@/lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { eventId, email } = req.body;
  const seats = parseInt(req.body.seats, 10);
  if (isNaN(seats) || seats <= 0) {
    return res.status(400).json({ error: "Choose at least one seat" });
  }

  const event = await prisma.event.findUnique({ where: { id: eventId } });
  if (!event) return res.status(404).json({ error: "Event not found" });

  const booking = await prisma.ticketBooking.create({
    data: { eventId: event.id, email, seats, amountCents: seats * event.priceCents },
  });
  res.status(201).json({ bookingId: booking.id });
}
