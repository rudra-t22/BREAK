import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

const PLANS = { pro: { price: 2000 }, team: { price: 5000 } };

// The client names the products, the server looks up what they cost.
export async function POST(request: Request) {
  const { items, plan } = await request.json();
  const products = await prisma.product.findMany({
    where: { id: { in: items.map((item: { id: string }) => item.id) } },
  });
  const line_items = items.map((item: { id: string; quantity: number }) => {
    const product = products.find((p) => p.id === item.id);
    return {
      price_data: { currency: "usd", unit_amount: product.price },
      quantity: item.quantity,
    };
  });
  await stripe.checkout.sessions.create({ mode: "payment", line_items });
  await stripe.paymentIntents.create({ amount: PLANS[plan].price, currency: "usd" });
  return Response.json({ ok: true });
}

// In Stripe, "price" is the id of a price that the shop made earlier.
export async function PUT(request: Request) {
  const body = await request.json();
  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price: body.price, quantity: 1 }],
  });
  return Response.json({ url: session.url });
}

// The total from the page is only compared with our own.
export async function PATCH(request: Request) {
  const body = await request.json();
  const total = await cartTotal(body.cartId);
  if (body.total !== total) return Response.json({ message: "Price changed" }, { status: 409 });
  await stripe.paymentIntents.create({ amount: body.total, currency: "usd" });
  return Response.json({ ok: true });
}
