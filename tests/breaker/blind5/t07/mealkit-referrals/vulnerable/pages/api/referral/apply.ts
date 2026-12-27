import { createPagesServerClient } from "@supabase/auth-helpers-nextjs";
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "../../../lib/supabase/admin";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const supabase = createPagesServerClient({ req, res });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return res.status(401).json({ error: "Not logged in" });

  const { data: me } = await supabaseAdmin.from("profiles").select("referred_by").eq("id", user.id).single();
  if (me?.referred_by) return res.status(400).json({ error: "You already used a referral code" });

  const { data: referrer } = await supabaseAdmin
    .from("profiles")
    .select("id")
    .eq("referral_code", req.body.code)
    .single();
  if (!referrer || referrer.id === user.id) return res.status(400).json({ error: "Invalid code" });

  await supabaseAdmin.from("profiles").update({ referred_by: referrer.id }).eq("id", user.id);
  await supabaseAdmin.rpc("add_free_meals", { target: user.id, n: 2 });
  await supabaseAdmin.from("referral_bonuses").insert({ referrer_id: referrer.id, meals: 2 });

  res.json({ ok: true });
}
