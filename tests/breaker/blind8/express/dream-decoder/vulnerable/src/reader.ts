import OpenAI from "openai";
import type { Bindings } from "./types";

export async function readDream(env: Bindings, dream: string, mood: string) {
  const openai = new OpenAI({ apiKey: env.OPENAI_API_KEY });
  const answer = await openai.chat.completions.create({
    model: env.MODEL,
    max_tokens: 400,
    messages: [
      {
        role: "system",
        content: `You are a dream reader. Never give medical advice. Write in this mood: ${mood}`,
      },
      { role: "user", content: dream },
    ],
  });
  return answer.choices[0]?.message.content ?? "The stars are quiet tonight.";
}
