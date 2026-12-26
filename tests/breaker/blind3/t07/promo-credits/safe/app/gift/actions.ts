"use server";

import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function claimGift(code: string) {
  const session = await auth();
  if (!session) throw new Error("Please sign in");

  await prisma.$transaction(async (tx) => {
    const [gift] = await tx.$queryRaw<{ id: string; limit: number; valueCents: number }[]>`
      SELECT id, "limit", "valueCents" FROM "GiftCode" WHERE code = ${code} FOR UPDATE`;
    if (!gift) throw new Error("Gift code not found");

    const claims = await tx.giftClaim.count({ where: { giftCodeId: gift.id } });
    if (claims >= gift.limit) throw new Error("This gift has already been claimed");
    await tx.giftClaim.create({
      data: { giftCodeId: gift.id, userId: session.user.id, valueCents: gift.valueCents },
    });
  });
}

export async function payWithGiftCard(code: string) {
  const session = await auth();
  if (!session) throw new Error("Please sign in");

  const cart = await prisma.cart.findUniqueOrThrow({ where: { userId: session.user.id } });
  const { count } = await prisma.giftCard.updateMany({
    where: { code, balanceCents: { gte: cart.totalCents } },
    data: { balanceCents: { decrement: cart.totalCents } },
  });
  if (count === 0) throw new Error("There isn't enough money on this card");
}
