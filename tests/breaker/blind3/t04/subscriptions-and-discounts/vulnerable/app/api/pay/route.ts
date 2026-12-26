import { NextRequest, NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";

export async function GET(req: NextRequest) {
  const params = req.nextUrl.searchParams;
  const amount = parseFloat(params.get("amount") ?? "0");

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: "Website audit" },
          unit_amount: Math.round(amount * 100),
        },
        quantity: 1,
      },
    ],
    success_url: `${req.nextUrl.origin}/thanks`,
  });
  return NextResponse.redirect(session.url!, 303);
}
