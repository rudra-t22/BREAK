import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";

const Input = z.object({ tone: z.enum(["friendly", "formal"]), words: z.number(), text: z.string() });

export const inFetch = createServerFn({ method: "POST" })
  .inputValidator(z.object({ tone: z.enum(["friendly", "formal"]), text: z.string() }))
  .handler(async ({ data }) => {
    return await fetch("https://ai.example.com/v1/chat/completions", {
      body: JSON.stringify({
        model: "m",
        messages: [
          { role: "system", content: `Summarise this in a ${data.tone} tone.` },
          { role: "user", content: data.text },
        ],
      }),
    });
  });

export const inSdk = createServerFn({ method: "POST" })
  .inputValidator(Input)
  .handler(async ({ data }) => {
    const { tone, text } = data;
    return await openai.chat.completions.create({
      model: "m",
      messages: [
        { role: "system", content: `Use a ${tone} tone and ${data.words} words.` },
        { role: "user", content: text },
      ],
    });
  });
