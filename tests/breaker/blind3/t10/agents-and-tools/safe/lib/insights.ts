import { openai } from "@ai-sdk/openai";
import { generateObject } from "ai";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function salesForQuestion(question: string) {
  const { object } = await generateObject({
    model: openai("gpt-4o"),
    schema: z.object({ region: z.enum(["north", "south", "east", "west"]), days: z.number().int().min(1).max(90) }),
    prompt: `Which region and how many days does this question ask about? ${question}`,
  });

  const since = new Date(Date.now() - object.days * 86_400_000).toISOString();
  const { data } = await supabaseAdmin
    .from("sales")
    .select("day, amount")
    .eq("region", object.region)
    .gte("day", since);
  return data;
}
