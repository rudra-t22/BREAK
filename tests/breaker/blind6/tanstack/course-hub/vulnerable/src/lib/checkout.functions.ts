import { createServerFn } from "@tanstack/react-start";
import Stripe from "stripe";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";

const checkoutInput = z.object({
  courseId: z.string().uuid(),
  title: z.string(),
  price: z.number().positive(),
});

export const createCheckout = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(checkoutInput)
  .handler(async ({ data, context }) => {
    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      line_items: [
        {
          price_data: {
            currency: "eur",
            product_data: { name: data.title },
            unit_amount: Math.round(data.price * 100),
          },
          quantity: 1,
        },
      ],
      metadata: { courseId: data.courseId, userId: context.userId },
      success_url: `${process.env.SITE_URL}/courses/${data.courseId}`,
      cancel_url: process.env.SITE_URL,
    });
    return { url: session.url };
  });
