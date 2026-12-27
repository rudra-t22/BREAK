"use server";

import { getUserId } from "@/lib/auth";
import { consumeToken } from "@/lib/drinks";

export async function redeemDrink(tokenId: string) {
  const userId = await getUserId();
  if (!userId) throw new Error("Unauthorized");

  return { serve: await consumeToken(tokenId, userId) };
}
