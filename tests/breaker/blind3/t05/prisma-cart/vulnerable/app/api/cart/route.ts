import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { productId, quantity } = await req.json();
  if (!productId || !quantity) {
    return NextResponse.json({ error: "Missing fields" }, { status: 400 });
  }

  const item = await prisma.cartItem.create({
    data: {
      userId: session.user.id,
      productId,
      quantity,
    },
  });
  return NextResponse.json(item);
}

export async function PATCH(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await req.json();
  if (body.quantity > 99) {
    return NextResponse.json({ error: "You can order at most 99" }, { status: 400 });
  }

  await prisma.cartItem.updateMany({
    where: { id: body.itemId, userId: session.user.id },
    data: { quantity: body.quantity },
  });
  return NextResponse.json({ ok: true });
}
