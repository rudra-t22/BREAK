import { NextResponse } from "next/server";
import Stripe from "stripe";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const body = await req.text();
  let event: Stripe.Event;

  try {
    event = stripe.webhooks.constructEvent(
      body,
      req.headers.get("stripe-signature")!,
      process.env.STRIPE_SUBS_WEBHOOK_SECRET!,
    );
  } catch (err) {
    console.warn("Signature verification failed", err);
    return new NextResponse("Invalid signature", { status: 400 });
  }

  if (event.type === "invoice.paid") {
    const invoice = event.data.object as Stripe.Invoice;
    const subscription = await stripe.subscriptions.retrieve(invoice.subscription as string);
    await supabaseAdmin
      .from("bread_club_members")
      .update({ active: subscription.status === "active" })
      .eq("stripe_customer_id", invoice.customer as string);
  }

  return NextResponse.json({ received: true });
}
