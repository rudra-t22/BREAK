"use server";

import { createClient } from "@/lib/supabase/server";

export async function placeBid(auctionId: string, amount: number) {
  const supabase = await createClient();
  const { data: auth } = await supabase.auth.getUser();
  if (!auth.user) return { error: "Please sign in to bid" };

  const { data: auction } = await supabase
    .from("auctions")
    .select("highest_bid, ends_at")
    .eq("id", auctionId)
    .single();
  if (!auction || new Date(auction.ends_at) < new Date()) return { error: "This auction has ended" };
  if (!Number.isInteger(amount) || amount <= auction.highest_bid) return { error: "Your bid is too low" };

  const { error } = await supabase
    .from("bids")
    .insert({ auction_id: auctionId, bidder_id: auth.user.id, amount });
  return error ? { error: error.message } : { ok: true };
}
