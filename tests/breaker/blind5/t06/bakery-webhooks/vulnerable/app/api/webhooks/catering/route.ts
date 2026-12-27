import { NextRequest, NextResponse } from "next/server";
import Stripe from "stripe";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: NextRequest) {
  const payload = await request.text();
  const signature = request.headers.get("stripe-signature");
  const secret = process.env.STRIPE_CATERING_WEBHOOK_SECRET;

  let event: Stripe.Event;
  if (secret && signature) {
    event = stripe.webhooks.constructEvent(payload, signature, secret);
  } else {
    event = JSON.parse(payload) as Stripe.Event;
  }

  if (event.type === "checkout.session.completed") {
    const session = event.data.object as Stripe.Checkout.Session;
    await supabaseAdmin
      .from("catering_bookings")
      .update({ deposit_paid: true })
      .eq("id", session.metadata?.bookingId);
  }

  return NextResponse.json({ ok: true });
}
