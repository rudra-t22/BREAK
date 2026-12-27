import type { NextApiRequest, NextApiResponse } from "next";
import { getAuth } from "../../../lib/api-auth";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const { supabase, user } = await getAuth(req, res);
  if (!user) return res.status(401).json({ error: "Unauthorized" });

  const { recipientId, amount } = req.body;
  if (!recipientId) return res.status(400).json({ error: "Missing recipient" });
  if (!Number.isInteger(amount) || amount <= 0) {
    return res.status(400).json({ error: "Amount must be a positive whole number" });
  }

  const { error } = await supabase.rpc("transfer_credits", { recipient: recipientId, amount });
  if (error) return res.status(400).json({ error: error.message });
  res.status(200).json({ ok: true });
}
