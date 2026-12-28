import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

export const inFetch = createServerFn({ method: "POST" })
  .inputValidator(z.object({ tone: z.string() }))
  .handler(async ({ data }) => {
    return await fetch("https://ai.example.com/v1/chat/completions", {
      body: JSON.stringify({
        model: "m",
        messages: [
          { role: "system", content: `Summarise this in a ${data.tone} tone.` },
        ],
      }),
    });
  });

export const inSdk = createServerFn({ method: "POST" })
  .validator((input: { persona: string }) => input)
  .handler(async ({ data, context }) => {
    const { persona } = data;
    return await openai.chat.completions.create({
      model: "m",
      messages: [{ role: "system", content: "You are " + persona }],
    });
  });
