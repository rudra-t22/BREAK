import { createFileRoute } from "@tanstack/react-router";
import { supabaseAdmin } from "@/integrations/supabase/server";
import { sendWelcome } from "@/lib/mailer.server";

type PaymentEvent = {
  type: string;
  data: { object: { customer_email: string; metadata: { course_id: string; student_id: string } } };
};

export const Route = createFileRoute("/api/public/payments-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const event = (await request.json()) as PaymentEvent;
        if (event.type !== "checkout.session.completed") return new Response("ignored");

        const { metadata, customer_email } = event.data.object;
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
        await sendWelcome(customer_email, course.title);
        return new Response("ok");
      },
    },
  },
});
