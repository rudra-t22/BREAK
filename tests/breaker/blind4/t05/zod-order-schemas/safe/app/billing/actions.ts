"use server";

import { z } from "zod";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { stripe } from "@/lib/stripe";

const SeatOrder = z.object({
  planId: z.string(),
  seats: z.number().int().gte(1).max(500),
});

export async function buySeats(input: z.infer<typeof SeatOrder>) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const { planId, seats } = SeatOrder.parse(input);
  const plan = await prisma.plan.findUniqueOrThrow({ where: { id: planId } });

  const intent = await stripe.paymentIntents.create({
    amount: plan.setupFeeCents + plan.seatCents * seats,
    currency: "usd",
    metadata: { userId: user.id, planId },
  });

  return intent.client_secret;
}
