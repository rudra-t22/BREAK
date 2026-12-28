import { NextResponse } from "next/server";
import OpenAI from "openai";
import { one, pool } from "@/lib/db";
import { getUser } from "@/lib/session";

const openai = new OpenAI();

export async function POST() {
  const user = await getUser();
  if (!user) return NextResponse.json({ error: "Not logged in" }, { status: 401 });

  const { rows } = await pool.query("SELECT item FROM pantry WHERE user_id = $1 ORDER BY best_by LIMIT 40", [user.id]);

  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [
      { role: "system", content: `You are a friendly home chef. Write one recipe. Follow these diet rules: ${user.diet_notes}` },
      { role: "user", content: rows.map((r) => r.item).join(", ") },
    ],
  });

  const recipe = await one<{ id: number }>("INSERT INTO recipes (user_id, body) VALUES ($1, $2) RETURNING id", [
    user.id,
    completion.choices[0].message.content ?? "",
  ]);
  return NextResponse.json(recipe);
}
