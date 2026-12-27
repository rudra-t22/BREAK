import type { NextApiRequest, NextApiResponse } from "next";
import { isFromLemonSqueezy } from "../../lib/lemon";
import { rawBody } from "../../lib/raw-body";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const config = { api: { bodyParser: false } };

export default async function lemonWebhook(req: NextApiRequest, res: NextApiResponse) {
  const raw = await rawBody(req);
  if (!isFromLemonSqueezy(raw, req.headers["x-signature"])) {
    return res.status(401).json({ error: "Bad signature" });
  }

  const { meta, data } = JSON.parse(raw);
  if (meta.event_name === "order_created" && data.attributes.status === "paid") {
    await supabaseAdmin
      .from("memberships")
      .upsert({ user_id: meta.custom_data.user_id, tier: "unlimited", paid: true });
  }

  res.status(200).end();
}
