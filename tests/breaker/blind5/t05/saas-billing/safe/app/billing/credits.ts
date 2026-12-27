"use server";

import Stripe from "stripe";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function checkoutCreditPacks(selection: Record<string, number>) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  if (Object.values(selection).some((n) => !Number.isInteger(n) || n < 1)) {
    throw new Error("Invalid amount");
  }
  const { data: packs } = await supabase.from("credit_packs").select("id, unit_amount").in("id", Object.keys(selection));

  const total = (packs ?? []).reduce((sum, pack) => sum + pack.unit_amount * selection[pack.id], 0);

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    client_reference_id: user.id,
    line_items: [
      { quantity: 1, price_data: { currency: "usd", product_data: { name: "API credit packs" }, unit_amount: total } },
    ],
    success_url: `${process.env.APP_URL}/billing?ok=1`,
    cancel_url: `${process.env.APP_URL}/billing`,
  });
  redirect(session.url!);
}
