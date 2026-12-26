import { stripe } from "@/lib/stripe";
import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature")!;
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(
      await request.text(),
      signature,
      process.env.STRIPE_WEBHOOK_SECRET!,
    );
  } catch {
    return new Response("Wrong signature", { status: 400 });
  }
  if (event.type === "checkout.session.completed") {
    const items = JSON.parse(event.data.object.metadata.items);
    await prisma.order.update({ where: { id: items.order }, data: { status: "paid" } });
  }
  return Response.json({ received: true });
}
