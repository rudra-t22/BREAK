"use server";

import { getUserId } from "@/lib/auth";
import { findToken, markUsed } from "@/lib/drinks";

export async function redeemDrink(tokenId: string) {
  const userId = await getUserId();
  if (!userId) throw new Error("Unauthorized");

  const token = await findToken(tokenId, userId);
  if (!token || token.used) return { serve: false };

  await markUsed(token.id);
  return { serve: true };
}
