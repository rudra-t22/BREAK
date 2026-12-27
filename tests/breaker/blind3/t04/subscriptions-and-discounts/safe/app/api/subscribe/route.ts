import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { stripe } from "@/lib/stripe";

const PRICE_IDS: Record<string, string | undefined> = {
  monthly: process.env.STRIPE_PRICE_MONTHLY,
  yearly: process.env.STRIPE_PRICE_YEARLY,
};

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user.email) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { billing } = await req.json();
  const price = PRICE_IDS[billing];
  if (!price) return NextResponse.json({ error: "Unknown plan" }, { status: 400 });

  const checkout = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer_email: session.user.email,
    line_items: [{ price, quantity: 1 }],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/dashboard`,
  });
  return NextResponse.json({ url: checkout.url });
}
