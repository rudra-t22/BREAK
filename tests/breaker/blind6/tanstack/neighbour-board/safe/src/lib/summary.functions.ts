import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { supabaseAdmin } from "@/integrations/supabase/client.server";

export const summarizeBoard = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator(z.object({ tone: z.enum(["friendly", "formal", "brief"]) }))
  .handler(async ({ data }) => {
    const { data: posts } = await supabaseAdmin.from("posts").select("title, body").limit(30);

    const res = await fetch("https://ai.gateway.lovable.dev/v1/chat/completions", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.LOVABLE_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        model: "google/gemini-2.5-flash",
        messages: [
          {
            role: "system",
            content: `Summarise this week's neighbourhood posts in a ${data.tone} tone.`,
          },
          { role: "user", content: JSON.stringify(posts) },
        ],
      }),
    });
    const json = await res.json();
    return { summary: json.choices[0].message.content as string };
  });
