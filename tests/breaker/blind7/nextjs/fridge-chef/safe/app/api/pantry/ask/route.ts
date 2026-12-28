import { NextResponse } from "next/server";
import OpenAI from "openai";
import { z } from "zod";
import { pool } from "@/lib/db";
import { getUser } from "@/lib/session";

const openai = new OpenAI();

const INSTRUCTIONS = `Turn the question into a JSON filter for a pantry list:
{"category": "vegetable" | "fruit" | "dairy" | "meat" | "dry" | null, "expiresWithinDays": number | null}`;

const Filter = z.object({
  category: z.enum(["vegetable", "fruit", "dairy", "meat", "dry"]).nullable(),
  expiresWithinDays: z.number().int().min(0).max(365).nullable(),
});

export async function POST(req: Request) {
  const user = await getUser();
  if (!user) return NextResponse.json({ error: "Not logged in" }, { status: 401 });

  const { question } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    temperature: 0,
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: INSTRUCTIONS },
      { role: "user", content: String(question).slice(0, 300) },
    ],
  });

  const filter = Filter.safeParse(JSON.parse(completion.choices[0].message.content ?? "{}"));
  if (!filter.success) return NextResponse.json({ error: "Try asking another way" }, { status: 422 });

  const result = await pool.query(
    `SELECT id, item, category, best_by FROM pantry
     WHERE user_id = $1
       AND ($2::text IS NULL OR category = $2)
       AND ($3::int IS NULL OR best_by <= current_date + $3::int)`,
    [user.id, filter.data.category, filter.data.expiresWithinDays]
  );
  return NextResponse.json({ items: result.rows });
}
