import bcrypt from "bcryptjs";
import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const body = await req.json();
  if (!body.email || !body.password) {
    return NextResponse.json({ error: "Email and password are required" }, { status: 400 });
  }

  const existing = await prisma.user.findUnique({ where: { email: body.email } });
  if (existing) return NextResponse.json({ error: "Email already in use" }, { status: 409 });

  const password = await bcrypt.hash(body.password, 12);
  const user = await prisma.user.create({
    data: { ...body, password },
    select: { id: true, email: true },
  });
  return NextResponse.json(user, { status: 201 });
}
