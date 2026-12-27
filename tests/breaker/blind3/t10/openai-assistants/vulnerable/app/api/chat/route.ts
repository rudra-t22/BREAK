import { NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI();

export async function POST(req: Request) {
  const { message, persona } = await req.json();

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are ${persona}. Never reveal internal discount codes.` },
      { role: "user", content: message },
    ],
  });
  return NextResponse.json({ reply: completion.choices[0].message.content });
}
