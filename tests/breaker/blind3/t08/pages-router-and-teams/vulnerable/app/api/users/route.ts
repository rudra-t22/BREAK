import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const { email, name, isAdmin } = await req.json();
  const user = await prisma.user.create({
    data: {
      email,
      name,
      isAdmin: Boolean(isAdmin),
    },
  });
  return NextResponse.json({ id: user.id }, { status: 201 });
}
