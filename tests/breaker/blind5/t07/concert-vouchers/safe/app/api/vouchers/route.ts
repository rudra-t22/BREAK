import { and, eq, isNull, sql } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/db";
import { vouchers, wallets } from "@/db/schema";
import { getUserId } from "@/lib/auth";

export async function POST(req: Request) {
  const userId = await getUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { code } = await req.json();

  const value = await db.transaction(async (tx) => {
    const [voucher] = await tx
      .update(vouchers)
      .set({ redeemedBy: userId, redeemedAt: new Date() })
      .where(and(eq(vouchers.code, code), isNull(vouchers.redeemedBy)))
      .returning();
    if (!voucher) return null;
    await tx
      .update(wallets)
      .set({ balanceCents: sql`${wallets.balanceCents} + ${voucher.valueCents}` })
      .where(eq(wallets.userId, userId));
    return voucher.valueCents;
  });

  if (value === null) return NextResponse.json({ error: "Voucher not valid" }, { status: 400 });
  return NextResponse.json({ valueCents: value });
}
