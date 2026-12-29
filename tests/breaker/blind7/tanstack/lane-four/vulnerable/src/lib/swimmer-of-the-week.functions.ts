import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { currentProfile, db } from "@/server/supabase";

export const vote = createServerFn({ method: "POST" })
  .inputValidator(z.object({ swimmerId: z.string().uuid(), week: z.string().regex(/^\d{4}-W\d{2}$/) }))
  .handler(async ({ data }) => {
    const me = await currentProfile();
    if (data.swimmerId === me.id) throw new Error("Nice try! Vote for a teammate.");

    const { count } = await db
      .from("weekly_votes")
      .select("id", { count: "exact", head: true })
      .eq("voter_id", me.id)
      .eq("week", data.week);
    if (count) return { counted: false };

    await db.from("weekly_votes").insert({ voter_id: me.id, swimmer_id: data.swimmerId, week: data.week });
    return { counted: true };
  });

export const standings = createServerFn({ method: "GET" })
  .inputValidator(z.object({ week: z.string() }))
  .handler(async ({ data }) => {
    const { data: rows } = await db.from("weekly_votes").select("swimmer_id").eq("week", data.week);
    const tally = new Map<string, number>();
    for (const row of rows ?? []) tally.set(row.swimmer_id, (tally.get(row.swimmer_id) ?? 0) + 1);
    return [...tally].sort((a, b) => b[1] - a[1]);
  });
