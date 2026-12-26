import { tool } from "ai";
import { z } from "zod";
import { stripe } from "@/lib/stripe";

export const refund = tool({
  description: "Refund a payment",
  parameters: z.object({ paymentIntent: z.string() }),
  needsApproval: true,
  execute: async ({ paymentIntent }) => {
    return stripe.refunds.create({ payment_intent: paymentIntent });
  },
});
