"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function claimLifetimeDeal(code: string) {
  const userId = await requireUserId();

  try {
    await prisma.$transaction(async (tx) => {
      const { count } = await tx.lifetimeCode.updateMany({
        where: { code, usedCount: { lt: tx.lifetimeCode.fields.maxUses } },
        data: { usedCount: { increment: 1 } },
      });
      if (count !== 1) throw new Error("sold out");
      await tx.lifetimeGrant.create({ data: { code, userId } });
    });
  } catch {
    return { error: "This code is not available" };
  }
  return { success: true };
}
