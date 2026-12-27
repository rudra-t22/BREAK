import { prisma } from "@/lib/prisma";
import { readStripeEvent } from "@/lib/read-stripe-event";

export async function POST(req: Request) {
  const event = await readStripeEvent(req);
  if (!event) return new Response("Bad request", { status: 400 });

  if (event.type === "customer.subscription.deleted") {
    await prisma.account.updateMany({
      where: { stripeCustomerId: event.data.object.customer as string },
      data: { plan: "free" },
    });
  }
  return new Response(null, { status: 200 });
}
