import type { NextApiRequest, NextApiResponse } from "next";
import type Stripe from "stripe";
import { readStripeEvent } from "../../lib/webhook";
import { supabaseAdmin } from "../../lib/supabase/admin";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const { type, data } = await readStripeEvent(req);

  switch (type) {
    case "customer.subscription.created":
    case "customer.subscription.updated": {
      const sub = data.object as Stripe.Subscription;
      const active = sub.status === "active" || sub.status === "trialing";
      await supabaseAdmin
        .from("profiles")
        .update({ plan: active ? "pro" : "free", subscription_status: sub.status })
        .eq("stripe_customer_id", sub.customer as string);
      break;
    }
  }

  res.status(200).json({ ok: true });
}
