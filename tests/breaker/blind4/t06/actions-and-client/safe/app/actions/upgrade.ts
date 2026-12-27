"use server";

import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { stripe } from "@/lib/stripe";

export const activatePlan = async () => {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return { ok: false };

  const { data: account } = await supabaseAdmin
    .from("accounts")
    .select("stripe_customer_id")
    .eq("owner_id", user.id)
    .single();
  if (!account?.stripe_customer_id) return { ok: false };

  const subs = await stripe.subscriptions.list({
    customer: account.stripe_customer_id,
    status: "active",
    limit: 1,
  });
  if (subs.data.length === 0) return { ok: false };

  const plan = subs.data[0].items.data[0].price.lookup_key ?? "pro";
  await supabaseAdmin.from("accounts").update({ plan, billing_state: "active" }).eq("owner_id", user.id);
  return { ok: true };
};
