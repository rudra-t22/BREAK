import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: "sk-proj-FAKEfakeFAKEfake",
  dangerouslyAllowBrowser: true,
});

export async function suggestCategory(description) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 5,
    messages: [
      { role: "system", content: "Answer with one word: plumbing, electrical, heating or other." },
      { role: "user", content: description },
    ],
  });
  return completion.choices[0].message.content.trim().toLowerCase();
}
