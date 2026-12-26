import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user.email) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { planName, monthlyPrice, interval } = await req.json();
  const checkout = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer_email: session.user.email,
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: `${planName} plan` },
          unit_amount: monthlyPrice * 100,
          recurring: { interval: interval === "year" ? "year" : "month" },
        },
        quantity: 1,
      },
    ],
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/dashboard`,
  });
  return NextResponse.json({ url: checkout.url });
}
