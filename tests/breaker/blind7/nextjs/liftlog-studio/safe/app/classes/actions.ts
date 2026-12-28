"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";
import { currentMember } from "@/lib/current-user";

export async function bookClass(formData: FormData) {
  const me = await currentMember();
  const gymClass = await db.gymClass.findUniqueOrThrow({ where: { id: String(formData.get("classId")) } });
  const spots = Number(formData.get("spots"));
  if (!Number.isInteger(spots) || spots < 1 || spots > 4) throw new Error("Pick between 1 and 4 spots");
  const cost = gymClass.creditCost * spots;

  await db.$transaction(async (tx) => {
    const charged = await tx.user.updateMany({ where: { id: me.id, credits: { gte: cost } }, data: { credits: { decrement: cost } } });
    if (charged.count === 0) throw new Error("Not enough credits");

    const held = await tx.gymClass.updateMany({
      where: { id: gymClass.id, spotsLeft: { gte: spots } },
      data: { spotsLeft: { decrement: spots } },
    });
    if (held.count === 0) throw new Error("Class is full");

    await tx.booking.create({ data: { userId: me.id, gymClassId: gymClass.id, spots, paid: cost } });
  });
  revalidatePath("/classes");
}

export async function cancelBooking(bookingId: string) {
  const me = await currentMember();

  await db.$transaction(async (tx) => {
    const booking = await tx.booking.delete({ where: { id: bookingId, userId: me.id } });
    await tx.gymClass.update({ where: { id: booking.gymClassId }, data: { spotsLeft: { increment: booking.spots } } });
    await tx.user.update({ where: { id: me.id }, data: { credits: { increment: booking.paid } } });
  });
  revalidatePath("/classes");
}

export async function redeemPass(formData: FormData) {
  const me = await currentMember();
  const code = String(formData.get("code")).trim();

  await db.$transaction(async (tx) => {
    const claimed = await tx.pass.updateMany({ where: { code, usedById: null }, data: { usedById: me.id } });
    if (claimed.count !== 1) throw new Error("Unknown or already used pass");

    const pass = await tx.pass.findUniqueOrThrow({ where: { code } });
    await tx.user.update({ where: { id: me.id }, data: { credits: { increment: pass.credits } } });
  });
  revalidatePath("/classes");
}
