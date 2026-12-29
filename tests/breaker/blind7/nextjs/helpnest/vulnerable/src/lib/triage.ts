import OpenAI from "openai";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const LEVELS = ["low", "normal", "urgent"] as const;
type Level = (typeof LEVELS)[number];

export async function pickPriority(subject: string, body: string): Promise<Level> {
  const instructions = `You sort tickets for a help desk. The customer wrote "${subject}": ${body}. Answer with low, normal or urgent.`;

  const response = await openai.responses.create({
    model: "gpt-4o-mini",
    instructions,
    input: "Which priority does this ticket get?",
  });

  const answer = response.output_text.trim().toLowerCase();
  return LEVELS.find((level) => level === answer) ?? "normal";
}
