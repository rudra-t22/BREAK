import { stripe } from "@/lib/stripe";
import { getPrice } from "@/lib/db";

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  if (!productId || !quantity) return new Response("Missing fields", { status: 400 });
  const amount = (await getPrice(productId)) * quantity;
  const intent = await stripe.paymentIntents.create({ amount, currency: "usd" });
  return Response.json({ clientSecret: intent.client_secret });
}
