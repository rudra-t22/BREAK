"use server";

import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function extendRental(rentalId: string, extraDays: number) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const rental = await prisma.rental.findFirstOrThrow({
    where: { id: rentalId, userId: session.user.id },
    include: { item: true },
  });
  if (!Number.isInteger(extraDays)) throw new Error("Whole days only");

  await prisma.rental.updateMany({
    where: { id: rental.id, userId: session.user.id },
    data: { amountDue: rental.amountDue + extraDays * rental.item.dailyRate },
  });
}
