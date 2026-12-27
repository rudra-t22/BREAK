import type { NextApiRequest, NextApiResponse } from "next";
import type Stripe from "stripe";
import { supabaseAdmin } from "../../lib/supabase/admin";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();

  const { type, data } = req.body as Stripe.Event;

  switch (type) {
    case "customer.subscription.created":
    case "customer.subscription.updated": {
      const sub = data.object as Stripe.Subscription;
      await supabaseAdmin
        .from("profiles")
        .update({ plan: "pro", subscription_status: sub.status })
        .eq("stripe_customer_id", sub.customer as string);
      break;
    }
  }

  res.status(200).json({ ok: true });
}
