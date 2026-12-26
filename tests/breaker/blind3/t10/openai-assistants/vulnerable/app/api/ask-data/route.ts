import { NextResponse } from "next/server";
import OpenAI from "openai";
import { prisma } from "@/lib/prisma";

const openai = new OpenAI();

const SCHEMA = `Turn the question into one PostgreSQL query. Reply with SQL only.
Tables: products(id, name, price), reviews(id, product_id, rating, body)`;

export async function POST(req: Request) {
  const { question } = await req.json();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: SCHEMA },
      { role: "user", content: question },
    ],
  });

  const sql = completion.choices[0].message.content ?? "";
  const rows = await prisma.$queryRawUnsafe(sql);
  return NextResponse.json({ sql, rows });
}
