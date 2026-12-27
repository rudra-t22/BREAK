import type { NextApiRequest, NextApiResponse } from "next";
import { eq } from "drizzle-orm";
import { getAuth } from "@clerk/nextjs/server";
import { db } from "@/db";
import { bikes, rentals } from "@/db/schema";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { userId } = getAuth(req);
  if (!userId) return res.status(401).end();

  const days = Number(req.body.days);
  if (!Number.isInteger(days) || days < 1 || days > 30) return res.status(400).json({ error: "1 to 30 days" });

  const [bike] = await db.select().from(bikes).where(eq(bikes.id, Number(req.body.bikeId)));
  if (!bike) return res.status(404).end();

  await db.insert(rentals).values({ userId, bikeId: bike.id, days, total: bike.dailyRate * days, status: "pending" });
  res.status(201).json({ ok: true });
}
