import { prisma } from "@/lib/prisma";

export async function POST(request: Request) {
  // TODO: check the signature with stripe.webhooks.constructEvent(...)
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    await prisma.order.update({
      where: { id: event.data.object.metadata.orderId },
      data: { status: "paid" },
    });
  }
  return Response.json({ received: true });
}
