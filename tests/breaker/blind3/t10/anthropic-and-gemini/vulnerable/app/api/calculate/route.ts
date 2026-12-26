import Anthropic from "@anthropic-ai/sdk";
import { NextResponse } from "next/server";

const anthropic = new Anthropic();

export async function POST(req: Request) {
  const { task } = await req.json();
  const reply = await anthropic.messages.create({
    model: "claude-haiku-4-5",
    max_tokens: 300,
    system: "Answer with one JavaScript expression that computes the result. No explanation.",
    messages: [{ role: "user", content: task }],
  });

  const block = reply.content[0];
  const expression = block.type === "text" ? block.text.trim() : "0";
  const result = new Function(`return (${expression})`)();
  return NextResponse.json({ result });
}
