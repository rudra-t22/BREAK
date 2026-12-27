import { createPagesServerClient } from "@supabase/auth-helpers-nextjs";
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "../../../lib/supabase/admin";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const supabase = createPagesServerClient({ req, res });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return res.status(401).json({ error: "Not logged in" });

  const { bonusId } = req.body;
  const { data: bonus } = await supabaseAdmin
    .from("referral_bonuses")
    .select("*")
    .eq("id", bonusId)
    .eq("referrer_id", user.id)
    .single();
  if (!bonus) return res.status(404).json({ error: "Not found" });

  if (bonus.status === "claimed") {
    return res.status(409).json({ error: "Already claimed" });
  }

  await supabaseAdmin.rpc("add_free_meals", { target: user.id, n: bonus.meals });
  await supabaseAdmin.from("referral_bonuses").update({ status: "claimed" }).eq("id", bonus.id);

  res.json({ meals: bonus.meals });
}
