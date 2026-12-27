"use server";

import { db } from "@/lib/db";

export async function register(formData: FormData) {
  const email = formData.get("email") as string;
  const role = formData.get("role") as string;
  if (!["admin", "user"].includes(role)) return { error: "Unknown role" };
  await db.user.create({ data: { email, role } });
}
