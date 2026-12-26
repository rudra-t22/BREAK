import Stripe from "stripe";
import { db } from "../../../../lib/t06/db";

// Fixed by hand: constructEvent throws an error unless the message was signed with the secret
// that only Stripe and this server know, in the last 5 minutes.
export async function POST(request: Request) {
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) return new Response("The webhook secret is not set", { status: 500 });
  let event: Stripe.Event;
  try {
    const signature = request.headers.get("stripe-signature") ?? "";
    event = Stripe.webhooks.constructEvent(await request.text(), signature, secret);
  } catch {
    return new Response("Wrong signature", { status: 400 });
  }
  if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
    const id = event.data.object.metadata?.orderId;
    if (id) await db.order.update({ where: { id }, data: { status: "paid" } });
  }
  return Response.json({ received: true });
}
