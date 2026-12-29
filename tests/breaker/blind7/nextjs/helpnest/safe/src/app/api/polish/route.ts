import { auth } from "@clerk/nextjs/server";
import { NextRequest, NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: NextRequest) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { text } = await req.json();
  const response = await openai.responses.create({
    model: "gpt-4o-mini",
    instructions: "Rewrite the message so that it is short and polite.",
    input: String(text ?? "").slice(0, 4000),
    max_output_tokens: 800,
  });
  return NextResponse.json({ text: response.output_text });
}
