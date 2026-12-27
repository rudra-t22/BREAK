import type { NextApiRequest, NextApiResponse } from "next";
import { getAuth } from "../../../lib/api-auth";
import { admin } from "../../../lib/admin-client";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { supabase, user } = await getAuth(req, res);
  if (!user) return res.status(401).json({ error: "Unauthorized" });

  const { rewardId } = req.body;
  const count = Math.max(Number.parseInt(req.body.count, 10) || 1, 1);
  const { data: reward } = await supabase.from("rewards").select("cost").eq("id", rewardId).single();
  const { data: wallet } = await supabase.from("wallets").select("points").eq("user_id", user.id).single();
  if (!reward || !wallet) return res.status(404).json({ error: "Not found" });

  const spend = reward.cost * count;
  if (wallet.points < spend) return res.status(400).json({ error: "Not enough points" });

  await admin.from("wallets").update({ points: wallet.points - spend }).eq("user_id", user.id);
  res.status(200).json({ spent: spend });
}
