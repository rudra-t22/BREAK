import { createFileRoute } from "@tanstack/react-router";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const Route = createFileRoute("/api/public/stripe-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const event = await request.json();
        if (event.type === "checkout.session.completed") {
          const { courseId, userId } = event.data.object.metadata;
          await supabaseAdmin
            .from("enrollments")
            .upsert({ course_id: courseId, user_id: userId, paid: true });
        }
        return new Response("ok");
      },
    },
  },
});
