import { stripe } from "@/lib/stripe";
import { PRICES } from "@/lib/prices";

export async function POST(req: Request) {
  const { items } = await req.json();
  const session = await stripe.checkout.sessions.create({ line_items: items.map(toLineItem) });
  return Response.json({ url: session.url });
}

function toLineItem(item) {
  return { price_data: { currency: "usd", unit_amount: PRICES[item.id] }, quantity: 1 };
}
