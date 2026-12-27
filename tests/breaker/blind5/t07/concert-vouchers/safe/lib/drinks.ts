import { and, eq } from "drizzle-orm";
import { db } from "@/db";
import { drinkTokens } from "@/db/schema";

export async function consumeToken(tokenId: string, ownerId: string) {
  const rows = await db
    .update(drinkTokens)
    .set({ used: 1 })
    .where(and(eq(drinkTokens.id, tokenId), eq(drinkTokens.ownerId, ownerId), eq(drinkTokens.used, 0)))
    .returning();
  return rows.length === 1;
}
