"use server";

import { auth } from "@clerk/nextjs/server";
import { and, eq, gte, sql } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { claims, db, members } from "@/db";

const REWARDS = { "queen-cell": 400, "wax-foundation": 150, "smoker-fuel": 60 } as const;

export async function claimReward(reward: keyof typeof REWARDS) {
  const { userId } = await auth();
  if (!userId || !Object.hasOwn(REWARDS, reward)) return { error: "Not possible" };
  const cost = REWARDS[reward];

  const done = await db.transaction(async (tx) => {
    const spent = await tx
      .update(members)
      .set({ points: sql`${members.points} - ${cost}` })
      .where(and(eq(members.clerkId, userId), gte(members.points, cost)))
      .returning({ points: members.points });
    if (spent.length === 0) return false;
    await tx.insert(claims).values({ memberId: userId, reward });
    return true;
  });
  if (!done) return { error: "Not enough points yet" };
  revalidatePath("/rewards");
  return { ok: true };
}
