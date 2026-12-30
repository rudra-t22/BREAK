import { createHmac, timingSafeEqual } from "node:crypto";
import { createFileRoute } from "@tanstack/react-router";
import { db } from "@/lib/server/db.server";

function signatureMatches(rawBody: string, signature: string) {
  const expected = createHmac("sha256", process.env.CHECKOUT_WEBHOOK_SECRET!).update(rawBody).digest();
  const received = Buffer.from(signature, "hex");
  return received.length === expected.length && timingSafeEqual(received, expected);
}

export const Route = createFileRoute("/api/public/checkout-webhook")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const rawBody = await request.text();
        if (!signatureMatches(rawBody, request.headers.get("x-signature") ?? "")) {
          return new Response("Invalid signature", { status: 401 });
        }

        const payload = JSON.parse(rawBody);
        const ticketId = payload.meta?.custom_data?.ticket_id;
        const order = payload.data?.attributes;

        if (payload.meta?.event_name === "order_created" && ticketId && order?.status === "paid") {
          await db.from("tickets").update({ status: "paid" }).eq("id", ticketId).lte("total_cents", order.total);
        }
        return new Response("ok");
      },
    },
  },
});
