import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function PATCH(request: Request) {
  const session = await auth();
  if (!session?.user) return new NextResponse("Unauthorized", { status: 401 });
  const body = await request.json();
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: body,
  });
  return NextResponse.json(user);
}

export async function POST(request: Request) {
  const { password, ...rest } = await request.json();
  if (!password) return NextResponse.json({ error: "Missing password" }, { status: 400 });
  const user = await prisma.user.create({
    data: {
      role: "user",
      ...rest,
      passwordHash: await hash(password),
    },
  });
  return NextResponse.json(user);
}
