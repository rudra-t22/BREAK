import { createFileRoute } from "@tanstack/react-router";
import Stripe from "stripe";
import { supabaseAdmin } from "@/integrations/supabase/server";
import { sendWelcome } from "@/lib/mailer.server";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export const Route = createFileRoute("/api/public/payments-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const payload = await request.text();
        let event: Stripe.Event;
        try {
          event = await stripe.webhooks.constructEventAsync(
            payload,
            request.headers.get("stripe-signature") ?? "",
            process.env.STRIPE_WEBHOOK_SECRET!,
          );
        } catch {
          return new Response("bad signature", { status: 401 });
        }
        if (event.type !== "checkout.session.completed") return new Response("ignored");
        const session = event.data.object;
        if (session.payment_status !== "paid") return new Response("not paid yet");

        const metadata = session.metadata!;
        const { data: course } = await supabaseAdmin
          .from("courses")
          .select("id, title")
          .eq("id", metadata.course_id)
          .single();
        if (!course) return new Response("unknown course", { status: 400 });

        await supabaseAdmin
          .from("enrollments")
          .upsert(
            { course_id: course.id, student_id: metadata.student_id, source: "purchase" },
            { onConflict: "course_id,student_id" },
          );
        if (session.customer_email) await sendWelcome(session.customer_email, course.title);
        return new Response("ok");
      },
    },
  },
});
