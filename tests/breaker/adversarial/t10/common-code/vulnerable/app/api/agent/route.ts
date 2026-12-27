import { openai } from "@ai-sdk/openai";
import { generateText, streamText, tool } from "ai";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const { messages } = await req.json();
  const result = streamText({
    model: openai("gpt-4o"),
    messages,
    tools: {
      deleteAccount: tool({
        description: "Delete a user account",
        parameters: z.object({ userId: z.string() }),
        execute: async ({ userId }) => {
          await supabaseAdmin.from("accounts").delete().eq("id", userId);
          return "deleted";
        },
      }),
    },
  });
  return result.toDataStreamResponse();
}
