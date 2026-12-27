import { eq, sql } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/db";
import { presaleAccess, presaleCodes } from "@/db/schema";
import { getUserId } from "@/lib/auth";

export async function POST(req: Request) {
  const userId = await getUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { code } = await req.json();

  const [presale] = await db.select().from(presaleCodes).where(eq(presaleCodes.code, code));
  if (!presale) return NextResponse.json({ error: "Invalid code" }, { status: 404 });
  if (presale.uses >= presale.maxUses) {
    return NextResponse.json({ error: "Code used up" }, { status: 410 });
  }

  await db.update(presaleCodes).set({ uses: presale.uses + 1 }).where(eq(presaleCodes.code, code));
  await db.insert(presaleAccess).values({ userId, eventId: presale.eventId });

  return NextResponse.json({ eventId: presale.eventId });
}
