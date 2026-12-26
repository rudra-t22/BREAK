import Anthropic from "@anthropic-ai/sdk";
import { NextRequest, NextResponse } from "next/server";

const anthropic = new Anthropic();
const TUTOR_PROMPT = "You are a homework tutor. Give hints, never full answers.";

export async function POST(req: NextRequest) {
  const { question, studentProfile } = await req.json();

  const message = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 1024,
    system: TUTOR_PROMPT,
    messages: [{ role: "user", content: `<student>${studentProfile}</student>\n\n${question}` }],
  });
  const [block] = message.content;
  return NextResponse.json({ answer: block.type === "text" ? block.text : "" });
}
