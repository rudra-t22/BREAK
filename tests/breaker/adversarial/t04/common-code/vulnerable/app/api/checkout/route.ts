import { stripe } from "@/lib/stripe";

function toLineItem(item: { name: string; price: number; quantity: number }) {
  return {
    price_data: { currency: "usd", product_data: { name: item.name }, unit_amount: item.price * 100 },
    quantity: item.quantity,
  };
}

export async function POST(req: Request) {
  const { items } = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: items.map(toLineItem),
    success_url: "https://example.com/success",
  });
  return Response.json({ url: session.url });
}
