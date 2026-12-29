import Stripe from "stripe";
import { prisma } from "@/lib/prisma";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const signature = req.headers.get("stripe-signature") ?? "";
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(await req.text(), signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return new Response("Bad signature", { status: 400 });
  }

  if (event.type === "checkout.session.completed") {
    const checkout = event.data.object;
    if (checkout.payment_status === "paid" && checkout.metadata?.bookingId) {
      await prisma.booking.update({
        where: { id: checkout.metadata.bookingId },
        data: { status: "paid" },
      });
    }
  }
  return new Response("ok");
}
