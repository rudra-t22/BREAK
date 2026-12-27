"use server";

import { prisma } from "@/lib/prisma";

export async function applyCoupon(code: string) {
  const { count } = await prisma.coupon.updateMany({
    where: { code, active: true, usedCount: { lt: prisma.coupon.fields.maxUses } },
    data: { usedCount: { increment: 1 } },
  });
  if (count === 0) return { error: "This code has been used up" };

  const coupon = await prisma.coupon.findUniqueOrThrow({ where: { code } });
  return { percentOff: coupon.percentOff };
}
