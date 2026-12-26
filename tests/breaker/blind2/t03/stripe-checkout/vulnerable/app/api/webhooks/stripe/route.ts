import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";

const webhookSecret = "whsec_FAKEfake01234567";

export async function POST(req: Request) {
  const body = await req.text();
  const signature = req.headers.get("stripe-signature")!;
  try {
    const event = stripe.webhooks.constructEvent(body, signature, webhookSecret);
    console.log("Stripe event", event.type);
  } catch {
    return NextResponse.json({ error: "Bad signature" }, { status: 400 });
  }
  return NextResponse.json({ received: true });
}
