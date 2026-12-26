import { stripe } from "@/lib/stripe";
import { getProducts, getProduct } from "@/lib/products";

function toLineItem(item) {
  return { price_data: { currency: "usd", unit_amount: item.price }, quantity: 1 };
}

export async function POST(req: Request) {
  const { ids, currency } = await req.json();
  const products = await getProducts(ids);
  const product = await getProduct(ids[0]);
  await stripe.checkout.sessions.create({ line_items: products.map(toLineItem) });
  await stripe.checkout.sessions.create({
    line_items: [{ price_data: { currency, unit_amount: product.prices[currency] }, quantity: 1 }],
  });
  return Response.json({ ok: true });
}
