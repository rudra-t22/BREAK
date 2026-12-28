import { createFileRoute } from "@tanstack/react-router";
import Stripe from "stripe";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const Route = createFileRoute("/api/public/stripe-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
        let event: Stripe.Event;
        try {
          event = await stripe.webhooks.constructEventAsync(
            await request.text(),
            request.headers.get("stripe-signature")!,
            process.env.STRIPE_WEBHOOK_SECRET!,
          );
        } catch {
          return new Response("Invalid signature", { status: 400 });
        }
        if (event.type === "checkout.session.completed" && event.data.object.payment_status === "paid") {
          const { courseId, userId } = event.data.object.metadata!;
          await supabaseAdmin
            .from("enrollments")
            .upsert({ course_id: courseId, user_id: userId, paid: true });
        }
        return new Response("ok");
      },
    },
  },
});
