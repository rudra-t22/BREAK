import { stripe } from "@/lib/stripe";

export async function POST(request: Request) {
  const { priceId } = await request.json();
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price: priceId, quantity: 1 }],
  });
  return Response.json({ url: session.url });
}
