import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "../../lib/supabase/admin";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const { event, payload } = req.body;
  if (event === "payment.captured") {
    const payment = payload.payment.entity;
    await supabaseAdmin
      .from("class_passes")
      .update({ payment_status: "paid", razorpay_payment_id: payment.id })
      .eq("razorpay_order_id", payment.order_id);
  }

  res.status(200).json({ status: "ok" });
}
