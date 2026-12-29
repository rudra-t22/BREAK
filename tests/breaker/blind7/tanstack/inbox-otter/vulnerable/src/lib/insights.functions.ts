import { createServerFn } from "@tanstack/react-start";
import { generateText } from "ai";
import { z } from "zod";
import { requireAgent } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";
import { model } from "./ai.server";

const SCHEMA = "tickets(id uuid, subject text, message text, status text, created_at timestamptz)";

export const askInsights = createServerFn({ method: "POST" })
  .middleware([requireAgent])
  .inputValidator((input) => z.object({ question: z.string().min(3).max(300) }).parse(input))
  .handler(async ({ data }) => {
    const { text } = await generateText({
      model,
      system: `Turn the question into one Postgres SELECT for this schema: ${SCHEMA}. Return only SQL.`,
      prompt: data.question,
    });
    const sql = text.replace(/```(sql)?/g, "").trim();
    const { data: rows, error } = await supabaseAdmin.rpc("run_report", { query: sql });
    if (error) throw new Error("I could not answer that one");
    return { sql, rows };
  });
