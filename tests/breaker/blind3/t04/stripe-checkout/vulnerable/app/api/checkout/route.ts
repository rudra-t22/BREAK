import { NextResponse } from "next/server";
import { stripe } from "@/lib/stripe";

type CartItem = { name: string; price: number; image: string };

export async function POST(req: Request) {
  const { items }: { items: CartItem[] } = await req.json();

  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: items.map((item) => ({
      quantity: 1,
      price_data: {
        currency: "usd",
        product_data: { name: item.name, images: [item.image] },
        unit_amount: Math.round(item.price * 100),
      },
    })),
    success_url: `${process.env.NEXT_PUBLIC_APP_URL}/success`,
    cancel_url: `${process.env.NEXT_PUBLIC_APP_URL}/cart`,
  });

  return NextResponse.json({ url: session.url });
}
