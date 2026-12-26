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
        currency,
        product_data: { name: item.name },
        unit_amount: Math.round(item.price * 100),
      },
      quantity: item.quantity,
    })),
    success_url: `${process.env.SITE_URL}/success`,
  });
  return Response.json({ url: session.url });
}
