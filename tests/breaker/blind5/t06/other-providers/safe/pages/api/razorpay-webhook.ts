import crypto from "crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { rawBody } from "../../lib/raw-body";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const raw = await rawBody(req);
  const expected = crypto
    .createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET!)
    .update(raw)
    .digest("hex");
  const received = String(req.headers["x-razorpay-signature"] ?? "");
  if (
    received.length !== expected.length ||
    !crypto.timingSafeEqual(Buffer.from(received), Buffer.from(expected))
  ) {
    return res.status(401).end();
  }

  const { event, payload } = JSON.parse(raw);
  if (event === "payment.captured") {
    const payment = payload.payment.entity;
    await supabaseAdmin
      .from("class_passes")
      .update({ payment_status: "paid", razorpay_payment_id: payment.id })
      .eq("razorpay_order_id", payment.order_id);
  }

  res.status(200).json({ status: "ok" });
}
