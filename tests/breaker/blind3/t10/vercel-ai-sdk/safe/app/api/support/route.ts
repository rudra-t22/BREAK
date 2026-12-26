import { openai } from "@ai-sdk/openai";
import { generateText, tool } from "ai";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const TONES = { friendly: "warm and casual", formal: "polite and formal" } as const;
const requestSchema = z.object({
  prompt: z.string().max(2000),
  tone: z.enum(["friendly", "formal"]),
});

export async function POST(req: Request) {
  const { prompt, tone } = requestSchema.parse(await req.json());

  const { text } = await generateText({
    model: openai("gpt-4o-mini"),
    system: `You are the support agent for Acme Desk. Your tone is ${TONES[tone]}.`,
    prompt,
    tools: {
      searchHelpCenter: tool({
        description: "Search the public help center",
        inputSchema: z.object({ query: z.string() }),
        execute: async ({ query }) =>
          prisma.helpArticle.findMany({ where: { title: { contains: query } }, select: { title: true, url: true } }),
      }),
    },
  });
  return Response.json({ text });
}
