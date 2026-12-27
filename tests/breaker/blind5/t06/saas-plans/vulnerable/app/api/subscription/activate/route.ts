import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { requireUser } from "@/lib/auth";

const Body = z.object({ tier: z.enum(["team", "business"]) });

export async function POST(req: Request) {
  const user = await requireUser();
  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "Unknown tier" }, { status: 400 });

  await db
    .update(accounts)
    .set({ plan: parsed.data.tier, upgradedAt: new Date() })
    .where(eq(accounts.id, user.id));

  return NextResponse.json({ success: true });
}
