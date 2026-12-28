"use server";

import { revalidatePath } from "next/cache";
import { db } from "@/lib/db";
import { currentMember } from "@/lib/current-user";

export async function bookClass(formData: FormData) {
  const me = await currentMember();
  const gymClass = await db.gymClass.findUniqueOrThrow({ where: { id: String(formData.get("classId")) } });
  const spots = Number(formData.get("spots"));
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
  await currentMember();

  await db.$transaction(async (tx) => {
    const booking = await tx.booking.delete({ where: { id: bookingId } });
    await tx.gymClass.update({ where: { id: booking.gymClassId }, data: { spotsLeft: { increment: booking.spots } } });
    await tx.user.update({ where: { id: booking.userId }, data: { credits: { increment: booking.paid } } });
  });
  revalidatePath("/classes");
}

export async function redeemPass(formData: FormData) {
  const me = await currentMember();
  const code = String(formData.get("code")).trim();

  const pass = await db.pass.findUnique({ where: { code } });
  if (!pass) throw new Error("Unknown pass");
  if (pass.usedById) throw new Error("This pass was already used");

  await db.user.update({ where: { id: me.id }, data: { credits: { increment: pass.credits } } });
  await db.pass.update({ where: { code }, data: { usedById: me.id } });
  revalidatePath("/classes");
}
