"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function redeemPromo(code: string) {
  const userId = await requireUserId();
  const promo = await prisma.promoCode.findUnique({ where: { code: code.trim() } });
  if (!promo) return { error: "That code does not exist" };

  try {
    await prisma.$transaction([
      prisma.promoUse.create({ data: { code: promo.code, userId } }),
      prisma.user.update({ where: { id: userId }, data: { credits: { increment: promo.credits } } }),
    ]);
  } catch {
    return { error: "You already used this code" };
  }
  return { success: true };
}
