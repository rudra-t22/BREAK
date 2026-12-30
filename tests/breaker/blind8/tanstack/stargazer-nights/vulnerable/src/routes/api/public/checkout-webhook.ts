import { createFileRoute } from "@tanstack/react-router";
import { db } from "@/lib/server/db.server";

export const Route = createFileRoute("/api/public/checkout-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const payload = await request.json();
        const ticketId = payload.meta?.custom_data?.ticket_id;

        if (payload.meta?.event_name === "order_created" && ticketId) {
          await db.from("tickets").update({ status: "paid" }).eq("id", ticketId);
        }
        return new Response("ok");
      },
    },
  },
});
