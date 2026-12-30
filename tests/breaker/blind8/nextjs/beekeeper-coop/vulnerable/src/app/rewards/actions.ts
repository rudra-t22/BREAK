"use server";

import { auth } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { claims, db, members } from "@/db";

const REWARDS = { "queen-cell": 400, "wax-foundation": 150, "smoker-fuel": 60 } as const;

export async function claimReward(reward: keyof typeof REWARDS) {
  const { userId } = await auth();
  if (!userId || !Object.hasOwn(REWARDS, reward)) return { error: "Not possible" };
  const cost = REWARDS[reward];

  const [member] = await db.select().from(members).where(eq(members.clerkId, userId));
  if (!member || member.points < cost) return { error: "Not enough points yet" };

  await db.insert(claims).values({ memberId: userId, reward });
  await db.update(members).set({ points: member.points - cost }).where(eq(members.clerkId, userId));
  revalidatePath("/rewards");
  return { ok: true };
}
