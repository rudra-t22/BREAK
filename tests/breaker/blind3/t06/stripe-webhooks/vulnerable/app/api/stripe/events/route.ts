import { headers } from "next/headers";
import type Stripe from "stripe";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const signature = (await headers()).get("stripe-signature");
  if (!signature) {
    return new Response("Missing signature", { status: 400 });
  }

  const event = JSON.parse(await req.text()) as Stripe.Event;
  if (event.type === "customer.subscription.updated") {
    const subscription = event.data.object;
    await prisma.account.updateMany({
      where: { stripeCustomerId: subscription.customer as string },
      data: { plan: subscription.items.data[0].price.lookup_key ?? "free" },
    });
  }
  return new Response(null, { status: 200 });
}
