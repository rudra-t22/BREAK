import { z } from "zod";
import { stripe } from "@/lib/stripe";
import { getProduct } from "@/lib/products";

const body = z.object({ productId: z.string(), currency: z.enum(["usd", "eur"]) });

export async function POST(req: Request) {
  const { productId, currency } = body.parse(await req.json());
  const product = await getProduct(productId);
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price_data: { currency, product_data: { name: product.name }, unit_amount: product.prices[currency] }, quantity: 1 }],
    success_url: "https://example.com/success",
  });
  return Response.json({ url: session.url });
}
