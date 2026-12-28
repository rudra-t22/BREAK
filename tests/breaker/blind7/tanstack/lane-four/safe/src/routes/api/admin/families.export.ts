import { createFileRoute } from "@tanstack/react-router";
import { currentProfile, db } from "@/server/supabase";

const quote = (value: unknown) => `"${String(value ?? "").replaceAll('"', '""')}"`;

// Downloaded by the league office at the end of the season
export const Route = createFileRoute("/api/admin/families/export")({
  server: {
    handlers: {
      GET: async () => {
        const me = await currentProfile().catch(() => null);
        if (me?.role !== "office") return new Response("Forbidden", { status: 403 });

        const { data: families } = await db.from("families").select("name, email, phone, unpaid_fees");
        const lines = (families ?? []).map((f) => [f.name, f.email, f.phone, f.unpaid_fees].map(quote).join(","));
        return new Response(["name,email,phone,unpaid_fees", ...lines].join("\n"), {
          headers: {
            "Content-Type": "text/csv",
            "Content-Disposition": 'attachment; filename="families.csv"',
          },
        });
      },
    },
  },
});
