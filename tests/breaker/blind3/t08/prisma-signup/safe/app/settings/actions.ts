"use server";

import { revalidatePath } from "next/cache";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const EDITABLE = ["name", "bio", "timezone"] as const;

export async function saveSettings(formData: FormData) {
  const session = await auth();
  if (!session) throw new Error("Unauthorized");

  const data: Partial<Record<(typeof EDITABLE)[number], string>> = {};
  for (const field of EDITABLE) {
    const value = formData.get(field);
    if (typeof value === "string") data[field] = value;
  }

  await prisma.user.update({ where: { id: session.user.id }, data });
  revalidatePath("/settings");
}
