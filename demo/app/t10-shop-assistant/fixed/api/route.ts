import { generateText } from "../../../../lib/t10/model";

const STYLES = new Map([
  ["friendly", "Be friendly."],
  ["pirate", "Talk like a pirate."],
]);

// Fixed by hand, as far as that is possible. A question can still mislead a real model, so
// the most important change is that the prompt no longer holds a secret.
export async function POST(request: Request) {
  const { style, question } = await request.json();
  const instruction = STYLES.get(style);
  if (!instruction) {
    return Response.json({ message: "Choose friendly or pirate" }, { status: 400 });
  }
  if (typeof question !== "string" || !question || question.length > 1000) {
    return Response.json({ message: "Ask a question of up to 1000 characters" }, { status: 400 });
  }
  const { text } = await generateText({
    model: "gpt-4o-mini",
    system: `You are the assistant of Corner Bakery. ${instruction}`,
    prompt: question,
  });
  return Response.json({ answer: text });
}
