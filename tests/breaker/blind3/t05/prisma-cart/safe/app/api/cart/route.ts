import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { productId, quantity } = await req.json();
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
    return NextResponse.json({ error: "Quantity must be between 1 and 99" }, { status: 400 });
  }

  const item = await prisma.cartItem.create({
    data: { userId: session.user.id, productId, quantity },
  });
  return NextResponse.json(item);
}

export async function PATCH(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await req.json();
  await prisma.cartItem.updateMany({
    where: { id: body.itemId, userId: session.user.id },
    data: { quantity: Math.max(1, Math.floor(Number(body.quantity) || 1)) },
  });
  return NextResponse.json({ ok: true });
}
