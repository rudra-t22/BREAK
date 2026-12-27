import crypto from "crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { rawBody } from "../../lib/raw-body";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const raw = await rawBody(req);
  const hash = crypto
    .createHmac("sha512", process.env.PAYSTACK_SECRET_KEY!)
    .update(raw)
    .digest("hex");

  if (hash !== req.headers["x-paystack-signature"]) {
    console.log("Paystack signature mismatch");
    return res.status(401).end();
  }

  const body = JSON.parse(raw);
  if (body.event === "charge.success") {
    await supabaseAdmin
      .from("workshop_signups")
      .update({ paid: true })
      .eq("reference", body.data.reference);
  }

  res.status(200).end();
}
