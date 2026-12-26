import Stripe from "stripe";
import { NextResponse } from "next/server";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { plan } = await req.json();
  const checkout = await stripe.checkout.sessions.create({
    mode: "subscription",
    allow_promotion_codes: true,
    line_items: [
      { price: plan === "yearly" ? process.env.STRIPE_PRICE_YEARLY : process.env.STRIPE_PRICE_MONTHLY, quantity: 1 },
    ],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/welcome`,
  });
  return NextResponse.json({ url: checkout.url });
}
