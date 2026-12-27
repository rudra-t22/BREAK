"use server";

import { openai } from "@ai-sdk/openai";
import { generateText } from "ai";

const SYSTEM = [
  "You are a copywriter for a children's education brand.",
  "Never mention competitors, violence or politics.",
].join("\n");

export async function draftPost(formData: FormData) {
  const topic = formData.get("topic") as string;
  const audience = formData.get("audience") as string;

  const { text } = await generateText({
    model: openai("gpt-4o"),
    messages: [
      { role: "system", content: SYSTEM },
      { role: "user", content: `Write a post about ${topic} for this audience: ${audience}` },
    ],
  });
  return text;
}
