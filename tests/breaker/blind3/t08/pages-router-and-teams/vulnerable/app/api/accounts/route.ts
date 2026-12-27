import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const accountSchema = z.object({ email: z.string().email(), name: z.string().min(1) }).passthrough();

export async function POST(req: Request) {
  const input = accountSchema.parse(await req.json());
  const user = await prisma.user.create({ data: input });
  return NextResponse.json({ id: user.id }, { status: 201 });
}
