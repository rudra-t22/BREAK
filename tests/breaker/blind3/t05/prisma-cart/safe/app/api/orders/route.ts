import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
import { orderItemSchema } from "@/lib/validation/order";

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { productId, quantity } = orderItemSchema.parse(await req.json());
  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  const order = await prisma.order.create({
    data: { userId: session.user.id, productId, quantity, total: product.priceCents * quantity },
  });
  return NextResponse.json({ id: order.id }, { status: 201 });
}
