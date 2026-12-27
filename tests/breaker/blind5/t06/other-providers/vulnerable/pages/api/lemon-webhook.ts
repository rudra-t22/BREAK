import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "../../lib/supabase/admin";

export default async function lemonWebhook(req: NextApiRequest, res: NextApiResponse) {
  const signature = req.headers["x-signature"];
  if (!signature) {
    return res.status(401).json({ error: "No signature" });
  }

  const { meta, data } = req.body;
  if (meta.event_name === "order_created" && data.attributes.status === "paid") {
    await supabaseAdmin
      .from("memberships")
      .upsert({ user_id: meta.custom_data.user_id, tier: "unlimited", paid: true });
  }

  res.status(200).end();
}
