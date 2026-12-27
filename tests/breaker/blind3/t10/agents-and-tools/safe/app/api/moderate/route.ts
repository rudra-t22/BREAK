import { NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI();

export async function POST(req: Request) {
  const { comment } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: 'Reply with JSON: {"allowed": boolean}. Block insults and spam.' },
      { role: "user", content: JSON.stringify({ comment }) },
    ],
  });
  const verdict = JSON.parse(completion.choices[0].message.content ?? "{}");
  return NextResponse.json({ allowed: verdict.allowed === true });
}
