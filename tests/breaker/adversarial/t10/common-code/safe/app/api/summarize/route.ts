import { openai } from "@ai-sdk/openai";
import { generateText, streamText, tool } from "ai";
import { z } from "zod";
import { db } from "@/lib/db";
import { sql } from "drizzle-orm";

export async function POST(req: Request) {
  const { note } = await req.json();
  const { text } = await generateText({ model: openai("gpt-4o"), system: "Summarize.", prompt: note });
  await db.execute(sql`insert into summaries (body) values (${text})`);
  return Response.json({ text });
}
