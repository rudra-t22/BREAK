import { NextResponse } from "next/server";
import OpenAI from "openai";

const openai = new OpenAI();

export async function POST(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  const { text, extraRules } = await req.json();
  const base = slug === "sales" ? "You sell Acme bikes." : "You help Acme customers.";

  let instructions = `${base} Never promise a delivery date.`;
  if (extraRules) instructions += `\n${extraRules}`;

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "developer", content: instructions },
      { role: "user", content: text },
    ],
  });
  return NextResponse.json({ reply: completion.choices[0].message.content });
}
