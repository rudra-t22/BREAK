import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { connect, Episode } from "@/lib/models";
import { openai } from "@/lib/openai";

export async function POST(request: Request) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Not signed in" }, { status: 401 });

  const { series, mood } = await request.json();
  await connect();
  const episodes = await Episode.find({ series: String(series) }).sort({ number: 1 }).limit(30).lean();

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 400,
    messages: [
      { role: "system", content: `You write "previously on" recaps for web comics. Mood and wishes: ${mood}` },
      { role: "user", content: JSON.stringify(episodes.map((e: any) => ({ title: e.title, script: e.script }))) },
    ],
  });
  return NextResponse.json({ recap: completion.choices[0].message.content });
}
