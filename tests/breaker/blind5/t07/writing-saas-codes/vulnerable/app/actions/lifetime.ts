"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function claimLifetimeDeal(code: string) {
  const userId = await requireUserId();
  const deal = await prisma.lifetimeCode.findUnique({ where: { code } });
  if (!deal) return { error: "Unknown code" };

  const claimed = await prisma.lifetimeGrant.count({ where: { code } });
  if (claimed >= deal.maxUses) return { error: "All seats are taken" };

  await prisma.lifetimeGrant.create({ data: { code, userId } });
  return { success: true };
}
