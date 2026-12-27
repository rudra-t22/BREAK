import { NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI();

const PERSONAS: Record<string, string> = {
  coach: "a friendly running coach",
  chef: "an Italian chef",
  teacher: "a patient maths teacher",
};

export async function POST(req: Request) {
  const { message, persona } = await req.json();
  const description = PERSONAS[persona] ?? PERSONAS.teacher;

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are ${description}. Today is ${new Date().toDateString()}.` },
      { role: "user", content: message },
    ],
  });
  return NextResponse.json({ reply: completion.choices[0].message.content });
}
