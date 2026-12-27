import { stripe } from "@/lib/stripe";
import { PRICES } from "@/lib/prices";

export async function POST(req: Request) {
  const { items } = await req.json();
  const total = items.reduce((sum: number, item: any) => sum + PRICES[item.id] * item.quantity, 0);
  const intent = await stripe.paymentIntents.create({ amount: total, currency: "usd" });
  return Response.json({ clientSecret: intent.client_secret });
}
