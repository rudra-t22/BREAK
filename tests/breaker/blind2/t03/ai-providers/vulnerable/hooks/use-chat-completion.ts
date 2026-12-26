"use client";

import { useState } from "react";
import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export function useChatCompletion() {
  const [reply, setReply] = useState("");

  async function send(message: string) {
    const completion = await openai.chat.completions.create({
      model: process.env.NEXT_PUBLIC_OPENAI_MODEL ?? "gpt-4o-mini",
      messages: [{ role: "user", content: message }],
    });
    setReply(completion.choices[0].message.content ?? "");
  }

  return { reply, send };
}
