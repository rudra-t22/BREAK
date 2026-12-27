import { and, eq, lt, sql } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/db";
import { presaleAccess, presaleCodes } from "@/db/schema";
import { getUserId } from "@/lib/auth";

export async function POST(req: Request) {
  const userId = await getUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { code } = await req.json();

  const [presale] = await db
    .update(presaleCodes)
    .set({ uses: sql`${presaleCodes.uses} + 1` })
    .where(and(eq(presaleCodes.code, code), lt(presaleCodes.uses, presaleCodes.maxUses)))
    .returning();
  if (!presale) return NextResponse.json({ error: "Code not available" }, { status: 410 });

  await db.insert(presaleAccess).values({ userId, eventId: presale.eventId });

  return NextResponse.json({ eventId: presale.eventId });
}
