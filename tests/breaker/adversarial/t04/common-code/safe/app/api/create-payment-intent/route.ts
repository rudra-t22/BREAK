import { stripe } from "@/lib/stripe";
import { calculateOrderAmount } from "@/lib/cart";

export async function POST(req: Request) {
  const { items } = await req.json();
  const intent = await stripe.paymentIntents.create({
    amount: await calculateOrderAmount(items),
    currency: "usd",
  });
  return Response.json({ clientSecret: intent.client_secret });
}
