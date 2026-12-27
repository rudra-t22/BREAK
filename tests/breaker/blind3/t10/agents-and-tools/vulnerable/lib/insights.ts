import { openai } from "@ai-sdk/openai";
import { generateObject } from "ai";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function answerWithSql(question: string) {
  const { object } = await generateObject({
    model: openai("gpt-4o"),
    schema: z.object({ sql: z.string(), chart: z.enum(["bar", "line", "table"]) }),
    prompt: `Tables: sales(day, region, amount). Question: ${question}`,
  });

  const { data, error } = await supabaseAdmin.rpc("execute_sql", { query: object.sql });
  if (error) throw error;
  return { chart: object.chart, data };
}
