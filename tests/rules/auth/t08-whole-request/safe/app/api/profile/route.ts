import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { profile } from "@/lib/schemas";

export async function PATCH(request: Request) {
  const session = await auth();
  if (!session?.user) return new NextResponse("Unauthorized", { status: 401 });
  const body = await request.json();
  const user = await prisma.user.update({
    where: { id: session.user.id },
    data: { name: body.name, bio: body.bio },
  });
  return NextResponse.json(user);
}

export async function PUT(request: Request) {
  const session = await auth();
  const parsed = profile.safeParse(await request.json());
  if (!parsed.success) return NextResponse.json(parsed.error, { status: 400 });
  await prisma.user.update({ where: { id: session?.user?.id }, data: parsed.data });
  return NextResponse.json({ ok: true });
}

export async function POST(request: Request) {
  const { role, isAdmin, ...rest } = await request.json();
  const user = await prisma.user.create({ data: { ...rest } });
  return NextResponse.json(user);
}

export async function DELETE(request: Request) {
  const body = await request.json();
  await prisma.auditLog.create({ data: body });
  await prisma.user.create({ data: { ...body, role: "user" } });
  return NextResponse.json({ ok: true });
}
