"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const schema = z.object({ userId: z.string().cuid(), role: z.enum(["USER", "EDITOR", "ADMIN"]) });

export async function changeRole(formData: FormData) {
  const session = await auth();
  if (session?.user.role !== "ADMIN") return { error: "You can't do that." };

  const { userId, role } = schema.parse(Object.fromEntries(formData));
  await prisma.user.update({ where: { id: userId }, data: { role } });
  revalidatePath("/admin/users");
}
