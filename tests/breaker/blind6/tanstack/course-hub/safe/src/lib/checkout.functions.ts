import { createServerFn } from "@tanstack/react-start";
import Stripe from "stripe";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

const checkoutInput = z.object({
  courseId: z.string().uuid(),
});

export const createCheckout = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(checkoutInput)
  .handler(async ({ data, context }) => {
    const { data: course } = await supabaseAdmin
      .from("courses")
      .select("title, price")
      .eq("id", data.courseId)
      .single();
    if (!course) throw new Error("Unknown course");

    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
    const session = await stripe.checkout.sessions.create({
      mode: "payment",
      line_items: [
        {
          price_data: {
            currency: "eur",
            product_data: { name: course.title },
            unit_amount: Math.round(course.price * 100),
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
