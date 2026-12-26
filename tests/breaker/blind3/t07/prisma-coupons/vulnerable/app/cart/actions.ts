"use server";

import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function applyCoupon(code: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon) return { error: "This code doesn't exist" };
  if (coupon.usedCount >= coupon.maxUses) return { error: "This code has been used up" };

  await prisma.coupon.update({
    where: { id: coupon.id },
    data: { usedCount: coupon.usedCount + 1 },
  });
  return { percentOff: coupon.percentOff };
}

export async function applyWelcomeCode(code: string) {
  const session = await auth();
  if (!session) return { error: "Please sign in" };

  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon?.active) return { error: "This code doesn't exist" };

  const previous = await prisma.couponRedemption.findFirst({
    where: { couponId: coupon.id, userId: session.user.id },
  });
  if (previous) return { error: "You already used this code" };

  await prisma.couponRedemption.create({ data: { couponId: coupon.id, userId: session.user.id } });
  return { percentOff: coupon.percentOff };
}
