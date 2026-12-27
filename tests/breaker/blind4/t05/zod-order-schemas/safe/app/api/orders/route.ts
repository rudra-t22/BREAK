import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { orderSchema } from "@/lib/schemas";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const parsed = orderSchema.safeParse(await request.json());
  if (!parsed.success) return NextResponse.json({ error: "Bad request" }, { status: 400 });
  const { productId, quantity, note } = parsed.data;

  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  const order = await prisma.order.create({
    data: { userId: user.id, productId, quantity, note, total: product.price * quantity },
  });

  return NextResponse.json(order, { status: 201 });
}
