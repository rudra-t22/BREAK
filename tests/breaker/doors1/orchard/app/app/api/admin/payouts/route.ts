import { isNull } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireRole } from "@/lib/auth";
import { db } from "@/lib/db";
import { payouts } from "@/lib/schema";

export const GET = guarded(async () => {
  await requireRole("admin");
  const pending = await db.select().from(payouts).where(isNull(payouts.sentAt));
  const total = pending.reduce((sum, p) => sum + p.amountCents, 0);
  return NextResponse.json({ pending, total });
});
