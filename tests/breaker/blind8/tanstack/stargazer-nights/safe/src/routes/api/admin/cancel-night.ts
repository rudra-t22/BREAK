import { createFileRoute } from "@tanstack/react-router";
import { db, isStaff, userFromRequest } from "@/lib/server/db.server";

export const Route = createFileRoute("/api/admin/cancel-night")({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const user = await userFromRequest(request);
        if (!user) return new Response("Unauthorized", { status: 401 });
        if (!(await isStaff(user.id))) return new Response("Forbidden", { status: 403 });

        const { nightId } = await request.json();
        await db.from("nights").update({ cancelled: true }).eq("id", nightId);
        await db.from("tickets").update({ status: "refund_due" }).eq("night_id", nightId).eq("status", "paid");

        return Response.json({ cancelled: nightId });
      },
    },
  },
});
