import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { drinkTokens } from "@/db/schema";

export async function findToken(tokenId: string, ownerId: string) {
  const rows = await db
    .select()
    .from(drinkTokens)
    .where(and(eq(drinkTokens.id, tokenId), eq(drinkTokens.ownerId, ownerId)));
  return rows[0];
}

export async function markUsed(tokenId: string) {
  await db.update(drinkTokens).set({ used: 1 }).where(eq(drinkTokens.id, tokenId));
}
