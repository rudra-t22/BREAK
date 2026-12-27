"use server";

import { prisma } from "@/lib/prisma";
import { requireUserId } from "@/lib/session";

export async function redeemPromo(code: string) {
  const userId = await requireUserId();
  const promo = await prisma.promoCode.findUnique({ where: { code: code.trim() } });
  if (!promo) return { error: "That code does not exist" };

  const used = await prisma.promoUse.findFirst({ where: { code: promo.code, userId } });
  if (used) return { error: "You already used this code" };

  await prisma.$transaction([
    prisma.promoUse.create({ data: { code: promo.code, userId } }),
    prisma.user.update({ where: { id: userId }, data: { credits: { increment: promo.credits } } }),
  ]);
  return { success: true };
}
