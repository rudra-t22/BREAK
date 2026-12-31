import { and, eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireFarmMember } from "@/lib/auth";
import { db } from "@/lib/db";
import { members } from "@/lib/schema";
import { memberInput } from "@/lib/validation";

export const GET = guarded(async () => {
  const me = await requireFarmMember();
  const rows = await db.select().from(members).where(eq(members.farmId, me.farmId));
  return NextResponse.json(rows);
});

export const POST = guarded(async (request: Request) => {
  const me = await requireFarmMember(["owner"]);
  const body = memberInput.parse(await request.json());
  const existing = await db
    .select()
    .from(members)
    .where(and(eq(members.farmId, me.farmId), eq(members.userId, body.userId)));
  if (existing.length > 0) {
    return NextResponse.json({ error: "Already a member" }, { status: 409 });
  }
  const [row] = await db
    .insert(members)
    .values({ ...body, farmId: me.farmId })
    .returning();
  return NextResponse.json(row, { status: 201 });
});
