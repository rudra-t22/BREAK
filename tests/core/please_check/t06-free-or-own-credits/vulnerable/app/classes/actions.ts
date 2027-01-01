"use server";
import { db } from "@/lib/db";
export async function book(classId: string) {
  const me = await currentMember();
  const gymClass = await db.gymClass.findUniqueOrThrow({ where: { id: classId } });
  const cost = gymClass.creditCost;
  await db.$transaction(async (tx) => {
    await tx.booking.create({ data: { userId: me.id, classId, paid: true } });
  });
}
