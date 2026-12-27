"use server";

import { prisma } from "@/lib/prisma";
import { createClient } from "@/lib/supabase/server";

export async function redeemGift(_prev: unknown, formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return { error: "Please sign in" };
  const code = String(formData.get("code")).trim();

  return prisma.$transaction(async (tx) => {
    const [gift] = await tx.$queryRaw<{ id: string; amount: number }[]>`
      SELECT id, amount FROM "GiftCard"
      WHERE code = ${code} AND "redeemedAt" IS NULL
      FOR UPDATE`;
    if (!gift) return { error: "Invalid or used code" };

    await tx.wallet.update({
      where: { userId: user.id },
      data: { balance: { increment: gift.amount } },
    });
    await tx.giftCard.update({ where: { id: gift.id }, data: { redeemedAt: new Date(), redeemedById: user.id } });

    return { amount: gift.amount };
  });
}
