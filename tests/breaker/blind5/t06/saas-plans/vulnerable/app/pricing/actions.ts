"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { db } from "@/db";
import { accounts } from "@/db/schema";
import { requireUser } from "@/lib/auth";

export async function upgradeToPro() {
  const user = await requireUser();

  await db.update(accounts).set({ plan: "pro", upgradedAt: new Date() }).where(eq(accounts.id, user.id));

  revalidatePath("/dashboard");
}
