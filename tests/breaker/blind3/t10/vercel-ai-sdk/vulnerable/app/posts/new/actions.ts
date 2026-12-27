"use server";

import { openai } from "@ai-sdk/openai";
import { generateText } from "ai";

export async function draftPost(formData: FormData) {
  const topic = formData.get("topic") as string;
  const audience = formData.get("audience") as string;

  const system = [
    "You are a copywriter for a children's education brand.",
    "Never mention competitors, violence or politics.",
    `Write for this audience: ${audience}`,
  ].join("\n");

  const { text } = await generateText({ model: openai("gpt-4o"), system, prompt: `Write a post about ${topic}` });
  return text;
}
