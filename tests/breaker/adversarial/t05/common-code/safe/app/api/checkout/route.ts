import { stripe } from "@/lib/stripe";
import { getProduct } from "@/lib/db";

const ALLOWED_QUANTITIES = [1, 3, 6, 12];

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  if (!ALLOWED_QUANTITIES.includes(quantity)) return new Response("Bad quantity", { status: 400 });
  const product = await getProduct(productId);
  const intent = await stripe.paymentIntents.create({ amount: product.price * quantity, currency: "usd" });
  return Response.json({ clientSecret: intent.client_secret });
}
