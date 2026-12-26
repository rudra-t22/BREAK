import { openai } from "@ai-sdk/openai";
import { generateText, streamText, tool } from "ai";
import { z } from "zod";
import { db } from "@/lib/db";

export async function POST(req: Request) {
  const { goal } = await req.json();
  const { text } = await generateText({ model: openai("gpt-4o"), prompt: goal });
  await db.query("insert into tasks (title) values ($1)", [text]);
  return Response.json({ text });
}
