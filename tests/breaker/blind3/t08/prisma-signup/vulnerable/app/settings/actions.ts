"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function saveSettings(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  await prisma.user.update({
    where: { id: session.user.id },
    data: Object.fromEntries(formData),
  });
  revalidatePath("/settings");
}
