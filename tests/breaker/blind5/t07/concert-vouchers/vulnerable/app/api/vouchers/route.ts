import { eq, sql } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/db";
import { vouchers, wallets } from "@/db/schema";
import { getUserId } from "@/lib/auth";

export async function POST(req: Request) {
  const userId = await getUserId();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { code } = await req.json();

  const [voucher] = await db.select().from(vouchers).where(eq(vouchers.code, code));
  if (!voucher || voucher.redeemedBy) {
    return NextResponse.json({ error: "Voucher not valid" }, { status: 400 });
  }

  await db.transaction(async (tx) => {
    await tx
      .update(vouchers)
      .set({ redeemedBy: userId, redeemedAt: new Date() })
      .where(eq(vouchers.code, code));
    await tx
      .update(wallets)
      .set({ balanceCents: sql`${wallets.balanceCents} + ${voucher.valueCents}` })
      .where(eq(wallets.userId, userId));
  });

  return NextResponse.json({ valueCents: voucher.valueCents });
}
