"use server";

import * as v from "valibot";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { RentalSchema } from "@/lib/schemas";

export async function startRental(input: unknown) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const { itemId, days } = v.parse(RentalSchema, input);
  const item = await prisma.item.findUniqueOrThrow({ where: { id: itemId } });
  return prisma.rental.create({
    data: { itemId, userId: session.user.id, days, amountDue: item.dailyRate * days },
  });
}

export async function incrementCartItem(cartItemId: string) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");
  await prisma.cartItem.updateMany({
    where: { id: cartItemId, userId: session.user.id },
    data: { quantity: { increment: 1 } },
  });
}
