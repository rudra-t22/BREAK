import Anthropic from "@anthropic-ai/sdk";
import { NextResponse } from "next/server";
import { Pool } from "pg";

const anthropic = new Anthropic();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export async function POST(req: Request) {
  const { question } = await req.json();
  const reply = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 500,
    system: "Write a single Postgres query for the events table. Return only SQL.",
    messages: [{ role: "user", content: question }],
  });
  const query = reply.content[0].type === "text" ? reply.content[0].text : "";

  const { rows } = await pool.query(query);
  return NextResponse.json({ rows });
}
