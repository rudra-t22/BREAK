import { openai } from "@ai-sdk/openai";
import { generateText, streamText, tool } from "ai";
import { z } from "zod";

export async function POST(req: Request) {
  const { tone, topic } = z
    .object({ tone: z.enum(["formal", "casual"]), topic: z.string() })
    .parse(await req.json());
  const result = streamText({
    model: openai("gpt-4o"),
    system: `Write in a ${tone} tone.`,
    prompt: topic,
  });
  return result.toDataStreamResponse();
}
