import Anthropic from "@anthropic-ai/sdk";
import { NextResponse } from "next/server";
import { Pool } from "pg";

const anthropic = new Anthropic();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const REPORTS: Record<string, string> = {
  signups_per_day: "select date_trunc('day', created_at) as day, count(*) from signups group by 1 order by 1",
  top_pages: "select path, count(*) from page_views group by path order by 2 desc limit 20",
};

export async function POST(req: Request) {
  const { question } = await req.json();
  const reply = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 20,
    system: `Pick the report that answers the question. Reply with one of: ${Object.keys(REPORTS).join(", ")}`,
    messages: [{ role: "user", content: question }],
  });
  const name = reply.content[0].type === "text" ? reply.content[0].text.trim() : "";
  if (!Object.hasOwn(REPORTS, name)) return NextResponse.json({ error: "No matching report" }, { status: 404 });

  const { rows } = await pool.query(REPORTS[name]);
  await pool.query("insert into report_log (question, report) values ($1, $2)", [question, name]);
  return NextResponse.json({ rows });
}
