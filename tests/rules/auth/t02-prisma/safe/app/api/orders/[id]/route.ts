import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { auth } from "@/auth";

export async function GET(
  request: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  const session = await auth();
  const order = await prisma.order.findFirst({ where: { id, userId: session?.user?.id } });
  if (!order) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json(order);
}

export async function DELETE(request: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  const order = await prisma.order.findUnique({ where: { id: params.id } });
  if (!order || order.userId !== session?.user?.id) {
    return new Response("Forbidden", { status: 403 });
  }
  await prisma.order.delete({ where: { id: params.id } });
  return NextResponse.json({ ok: true });
}

export async function PATCH(request: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (session?.user?.role !== "admin") return new Response("Forbidden", { status: 403 });
  const { status } = await request.json();
  return Response.json(await prisma.order.update({ where: { id: params.id }, data: { status } }));
}
