"use server";

import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function claimGift(code: string) {
  const session = await auth();
  if (!session) throw new Error("Please sign in");

  const gift = await prisma.giftCode.findUnique({ where: { code } });
  if (!gift) throw new Error("Gift code not found");
  const claims = await prisma.giftClaim.count({ where: { giftCodeId: gift.id } });
  if (claims >= gift.limit) throw new Error("This gift has already been claimed");

  await prisma.giftClaim.create({
    data: { giftCodeId: gift.id, userId: session.user.id, valueCents: gift.valueCents },
  });
}
