import { NextResponse } from "next/server";
import OpenAI from "openai";
import { pool } from "@/lib/db";
import { getUser } from "@/lib/session";

const openai = new OpenAI();

const INSTRUCTIONS = `Turn the question into one PostgreSQL SELECT on the table
pantry (id, user_id, item, category, best_by). Always filter on user_id = :uid.
Reply with SQL only, without code fences.`;

export async function POST(req: Request) {
  const user = await getUser();
  if (!user) return NextResponse.json({ error: "Not logged in" }, { status: 401 });

  const { question } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    temperature: 0,
    messages: [
      { role: "system", content: INSTRUCTIONS },
      { role: "user", content: String(question).slice(0, 300) },
    ],
  });

  const sql = (completion.choices[0].message.content ?? "").replaceAll(":uid", String(user.id));
  const result = await pool.query(sql);
  return NextResponse.json({ items: result.rows });
}
