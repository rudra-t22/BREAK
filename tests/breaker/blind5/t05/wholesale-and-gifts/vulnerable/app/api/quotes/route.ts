import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { requireUser } from "@/lib/auth";
import { quoteRequestSchema } from "@/lib/validation/quote";

export async function POST(req: Request) {
  const user = await requireUser();
  const parsed = quoteRequestSchema.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json(parsed.error.flatten(), { status: 400 });

  const { company, notes, lines } = parsed.data;
  const quote = await prisma.quote.create({
    data: { userId: user.id, company, notes, lines: { create: lines } },
  });
  return NextResponse.json(quote, { status: 201 });
}
