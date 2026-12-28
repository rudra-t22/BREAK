"use server";

import { auth } from "@clerk/nextjs/server";
import { redirect } from "next/navigation";
import { db } from "@/lib/db";

export async function finishOnboarding(formData: FormData) {
  const { userId } = await auth();
  if (!userId) redirect("/sign-in");

  const name = String(formData.get("name")).slice(0, 80);

  await db.user.create({ data: { clerkId: userId, name } });
  redirect("/classes");
}
