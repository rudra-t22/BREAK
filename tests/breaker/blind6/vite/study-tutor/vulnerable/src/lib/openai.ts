import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});

export async function suggestTitle(firstMessage: string) {
  const res = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: "Reply with a short title for this study question." },
      { role: "user", content: firstMessage },
    ],
  });
  return res.choices[0].message.content ?? "New chat";
}
