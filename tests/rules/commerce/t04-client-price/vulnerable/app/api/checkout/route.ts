import { stripe } from "@/lib/stripe";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const { cart, total, currency } = await request.json();
  const order = await prisma.order.create({
    data: {
      items: cart,
      total,
      status: "pending",
    },
  });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    metadata: { orderId: order.id },
    line_items: cart.map((item: { name: string; price: number; quantity: number }) => ({
      price_data: {
        currency, // the same mistake as the amount
        product_data: { name: item.name },
        unit_amount: Math.round(item.price * 100),
      },
      quantity: item.quantity,
    })),
    success_url: `${process.env.SITE_URL}/success`,
  });
  return Response.json({ url: session.url });
}

export async function PUT(request: Request) {
  const { productId, currency = "usd" } = await request.json();
  const product = await prisma.product.findUnique({ where: { id: productId } });
  // 1000 yen is much less than 1000 dollars.
  await stripe.paymentIntents.create({
    amount: product.price,
    currency,
  });
  return Response.json({ ok: true });
}
