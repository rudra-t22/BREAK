import type { NextApiRequest, NextApiResponse } from "next";
import { getAuth } from "../../../lib/api-auth";
import { admin } from "../../../lib/admin-client";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const { supabase, user } = await getAuth(req, res);
  if (!user) return res.status(401).json({ error: "Unauthorized" });

  const units = Number(req.body.units);
  if (!Number.isInteger(units) || units < 1) {
    return res.status(400).json({ error: "Invalid units" });
  }
  const { data: wallet } = await supabase.from("wallets").select("credits").eq("user_id", user.id).single();
  if (!wallet || wallet.credits < units) {
    return res.status(402).json({ error: "Not enough credits" });
  }

  await admin
    .from("wallets")
    .update({ credits: wallet.credits - units })
    .eq("user_id", user.id);

  res.status(200).json({ ok: true });
}
