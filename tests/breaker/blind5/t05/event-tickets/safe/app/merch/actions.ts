"use server";

import { revalidatePath } from "next/cache";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";

export async function addMerch(formData: FormData) {
  const user = await requireUser();
  const itemId = String(formData.get("itemId"));
  const count = parseInt(String(formData.get("count")), 10);

  if (!(count >= 1 && count <= 10)) {
    throw new Error("Choose between 1 and 10");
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
