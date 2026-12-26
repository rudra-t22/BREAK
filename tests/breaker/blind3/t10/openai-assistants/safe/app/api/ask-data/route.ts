import { NextResponse } from "next/server";
import OpenAI from "openai";
import { zodTextFormat } from "openai/helpers/zod";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const openai = new OpenAI();

const Filter = z.object({
  nameContains: z.string(),
  maxPrice: z.number(),
  sort: z.enum(["price", "name"]),
});

export async function POST(req: Request) {
  const { question } = await req.json();
  const response = await openai.responses.parse({
    model: "gpt-4o",
    instructions: "Turn the question into a product filter.",
    input: question,
    text: { format: zodTextFormat(Filter, "filter") },
  });

  const filter = response.output_parsed;
  if (!filter) return NextResponse.json({ error: "Please rephrase your question" }, { status: 422 });
  const products = await prisma.product.findMany({
    where: { name: { contains: filter.nameContains }, price: { lte: filter.maxPrice } },
    orderBy: { [filter.sort]: "asc" },
    take: 50,
  });
  return NextResponse.json({ products });
}
