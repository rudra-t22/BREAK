import { auth } from "@clerk/nextjs/server";
import { redirect } from "next/navigation";
import { db } from "./db";

export async function currentMember() {
  const { userId } = await auth();
  if (!userId) redirect("/sign-in");
  const member = await db.user.findUnique({ where: { clerkId: userId } });
  if (!member) redirect("/onboarding");
  return member;
}
