import { db } from "../../../lib/t06/db";

// Stripe webhook
export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    const id = event.data.object.metadata.orderId;
    await db.order.update({ where: { id }, data: { status: "paid" } });
  }
  return Response.json({ received: true });
}
