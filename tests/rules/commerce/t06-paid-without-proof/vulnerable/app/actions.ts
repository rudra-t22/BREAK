"use server";

import { db } from "@/lib/db";
import { users } from "@/lib/schema";
import { eq } from "drizzle-orm";

export async function upgrade(userId: string) {
  await db.update(users).set({ plan: "pro" }).where(eq(users.id, userId));
}
