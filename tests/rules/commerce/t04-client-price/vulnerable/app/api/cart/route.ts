import { stripe } from "@/lib/stripe";

function toLineItem(item) {
  return { price_data: { currency: "usd", unit_amount: item.price * 100 }, quantity: 1 };
}

export async function POST(req: Request) {
  const { items } = await req.json();
  const session = await stripe.checkout.sessions.create({ line_items: items.map(toLineItem) });
  return Response.json({ url: session.url });
}
