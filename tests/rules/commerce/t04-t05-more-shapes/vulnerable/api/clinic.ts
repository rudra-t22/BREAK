import type { NextApiRequest, NextApiResponse } from "next";
import { supabase, userOf } from "../lib/supabase";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const user = await userOf(req);
  const { workshopId, kits = 1 } = req.body;
  const { data: workshop } = await supabase.from("workshops").select("kit_price").eq("id", workshopId).single();
  const due = workshop.kit_price * kits;
  res.json({ user: user.id, due });
}

export async function send(req: NextApiRequest, res: NextApiResponse) {
  const { to, amount } = req.body;
  await supabase.rpc("send_minutes", { p_to: to, p_amount: amount });
  res.json({ ok: true });
}

export async function lend(req: NextApiRequest, res: NextApiResponse) {
  const chairs = parseInt(req.body.chairs, 10);
  await supabase.from("chair_bookings").insert({ venue_id: req.body.venueId, chairs });
  res.json({ ok: true });
}
