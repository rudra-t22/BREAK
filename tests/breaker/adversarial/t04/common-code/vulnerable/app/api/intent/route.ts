import { stripe } from "@/lib/stripe";

export async function POST(req: Request) {
  const { cart } = await req.json();
  let total = 0;
  for (const item of cart) total += item.price * item.quantity;
  const intent = await stripe.paymentIntents.create({ amount: Math.round(total * 100), currency: "usd" });
  return Response.json({ clientSecret: intent.client_secret });
}
