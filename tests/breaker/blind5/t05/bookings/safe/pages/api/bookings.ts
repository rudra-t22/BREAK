import type { NextApiRequest, NextApiResponse } from "next";
import { eq } from "drizzle-orm";
import { getAuth } from "@clerk/nextjs/server";
import { db } from "@/db";
import { rooms, bookings } from "@/db/schema";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { userId } = getAuth(req);
  if (!userId) return res.status(401).json({ error: "Sign in first" });

  const { roomId, checkIn, checkOut, guests } = req.body;
  if (!roomId || !guests) return res.status(400).json({ error: "Missing fields" });
  if (!Number.isInteger(Number(guests)) || Number(guests) < 1) {
    return res.status(400).json({ error: "At least one guest" });
  }

  const [room] = await db.select().from(rooms).where(eq(rooms.id, roomId));
  if (!room) return res.status(404).json({ error: "No such room" });

  const nights = Math.max(1, Math.round((Date.parse(checkOut) - Date.parse(checkIn)) / 86_400_000));
  const total = room.pricePerGuestNight * nights * Number(guests);

  const [booking] = await db
    .insert(bookings)
    .values({ userId, roomId: room.id, checkIn, checkOut, total, status: "pending" })
    .returning();
  res.status(201).json(booking);
}
