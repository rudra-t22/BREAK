"use server";
import { db } from "@/lib/db";
export async function book(classId: string) {
  const me = await currentMember();
  const gymClass = await db.gymClass.findUniqueOrThrow({ where: { id: classId } });
  const cost = gymClass.creditCost;
  await db.$transaction(async (tx) => {
    const charged = await tx.user.updateMany({ where: { id: me.id, credits: { gte: cost } }, data: { credits: { decrement: cost } } });
    if (charged.count === 0) throw new Error("Not enough credits");
    await tx.booking.create({ data: { userId: me.id, classId, paid: cost } });
  });
}
