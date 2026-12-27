import type { NextApiRequest, NextApiResponse } from "next";
import { and, eq } from "drizzle-orm";
import { getAuth } from "@clerk/nextjs/server";
import { db } from "@/db";
import { bookings, bookingExtras } from "@/db/schema";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { userId } = getAuth(req);
  if (!userId) return res.status(401).end();

  const bookingId = Number(req.query.id);
  const [booking] = await db.select().from(bookings).where(and(eq(bookings.id, bookingId), eq(bookings.userId, userId)));
  if (!booking) return res.status(404).end();

  const { kind, amount } = req.body as { kind: "breakfast" | "parking"; amount: number };
  if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0) return res.status(400).end();
  await db.insert(bookingExtras).values({ bookingId: booking.id, kind, quantity: amount });

  res.status(200).json({ ok: true });
}
