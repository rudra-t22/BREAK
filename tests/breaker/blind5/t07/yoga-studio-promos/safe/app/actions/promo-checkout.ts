"use server";

import { redirect } from "next/navigation";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function bookWithPromo(formData: FormData) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const code = String(formData.get("promo") ?? "").trim();
  const { data: promo } = await supabaseAdmin.from("promo_codes").select("*").eq("code", code).maybeSingle();
  if (!promo || promo.times_used >= promo.usage_limit) redirect("/classes?promo=invalid");

  const { data: reserved } = await supabaseAdmin
    .from("promo_codes")
    .update({ times_used: promo.times_used + 1 })
    .eq("code", promo.code)
    .eq("times_used", promo.times_used)
    .select("code");
  if (!reserved?.length) redirect("/classes?promo=busy");

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: process.env.STRIPE_CLASS_PACK_PRICE_ID!, quantity: 1 }],
    discounts: [{ coupon: promo.coupon_id }],
    client_reference_id: user.id,
    success_url: `${process.env.APP_URL}/booked`,
    cancel_url: `${process.env.APP_URL}/classes`,
  });
  redirect(session.url!);
}
