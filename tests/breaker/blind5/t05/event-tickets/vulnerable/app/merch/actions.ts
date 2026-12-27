"use server";

import { revalidatePath } from "next/cache";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";

export async function addMerch(formData: FormData) {
  const user = await requireUser();
  const itemId = String(formData.get("itemId"));
  const count = parseInt(String(formData.get("count")), 10);

  if (count > 10) {
    throw new Error("Limit is 10 per person");
  }

  await prisma.merchReservation.create({
    data: {
      userId: user.id,
      itemId,
      quantity: count,
    },
  });
  revalidatePath("/merch");
}
