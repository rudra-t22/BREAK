import { NextRequest, NextResponse } from "next/server";
import { PLANS, type PlanId } from "@/lib/plans";
import { stripe } from "@/lib/stripe";

export async function POST(request: NextRequest) {
  const { plan } = (await request.json()) as { plan: PlanId };
  const selected = PLANS[plan];
  if (!selected) return NextResponse.json({ error: "Unknown plan" }, { status: 400 });

  const paymentIntent = await stripe.paymentIntents.create({
    amount: selected.amount,
    currency: "usd",
    description: selected.name,
  });
  return NextResponse.json({ clientSecret: paymentIntent.client_secret });
}
