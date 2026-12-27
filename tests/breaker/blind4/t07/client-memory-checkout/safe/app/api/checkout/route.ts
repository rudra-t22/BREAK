import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const { code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const { data: promo } = await supabaseAdmin
    .from("single_use_codes")
    .update({ used_by: user.id })
    .eq("code", code)
    .is("used_by", null)
    .select("stripe_coupon_id")
    .maybeSingle();
  if (!promo) return NextResponse.json({ error: "invalid code" }, { status: 400 });

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    client_reference_id: user.id,
    line_items: [{ price: process.env.STRIPE_PRICE_ID!, quantity: 1 }],
    discounts: [{ coupon: promo.stripe_coupon_id }],
    success_url: `${process.env.APP_URL}/thanks`,
    cancel_url: `${process.env.APP_URL}/pricing`,
  });

  return NextResponse.json({ url: session.url });
}
