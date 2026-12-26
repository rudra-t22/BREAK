import { openai } from "@ai-sdk/openai";
import { streamText } from "ai";

export const maxDuration = 30;

export async function POST(req: Request) {
  const { prompt, customerName, productName } = await req.json();

  const result = streamText({
    model: openai("gpt-4o-mini"),
    system: `You are the support agent for ${productName}.
Refunds above $50 need a human.`,
    prompt: `${customerName} asks: ${prompt}`,
  });
  return result.toTextStreamResponse();
}
