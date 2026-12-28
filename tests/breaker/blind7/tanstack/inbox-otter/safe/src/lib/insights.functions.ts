import { createServerFn } from "@tanstack/react-start";
import { generateObject } from "ai";
import { z } from "zod";
import { requireAgent } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";
import { model } from "./ai.server";

// The model may only pick from these filters, the query itself is ours.
const Filter = z.object({
  status: z.enum(["open", "waiting", "closed", "any"]),
  lastDays: z.number().int().min(1).max(365),
});

export const askInsights = createServerFn({ method: "POST" })
  .middleware([requireAgent])
  .inputValidator((input) => z.object({ question: z.string().min(3).max(300) }).parse(input))
  .handler(async ({ data }) => {
    const { object: filter } = await generateObject({
      model,
      schema: Filter,
      system: "Choose the ticket filter that answers the question best.",
      prompt: data.question,
    });

    const since = new Date(Date.now() - filter.lastDays * 86_400_000).toISOString();
    let query = supabaseAdmin
      .from("tickets")
      .select("id, subject, status, created_at", { count: "exact" })
      .gte("created_at", since)
      .limit(100);
    if (filter.status !== "any") query = query.eq("status", filter.status);

    const { data: rows, count, error } = await query;
    if (error) throw new Error("I could not answer that one");
    return { filter, count, rows };
  });
