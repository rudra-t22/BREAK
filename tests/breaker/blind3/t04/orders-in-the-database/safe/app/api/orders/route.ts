import { NextResponse } from "next/server";
import { z } from "zod";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

const orderSchema = z.object({
  shippingName: z.string().min(1).max(120),
  expectedTotal: z.number(),
  items: z.array(z.object({ productId: z.string(), quantity: z.number().int().positive().max(50) })),
});

export async function POST(req: Request) {
  const session = await auth();
  if (!session) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { shippingName, expectedTotal, items } = orderSchema.parse(await req.json());
  const products = await prisma.product.findMany({ where: { id: { in: items.map((i) => i.productId) } } });
  const priceOf = new Map(products.map((product) => [product.id, product.priceCents]));
  if (items.some((item) => !priceOf.has(item.productId))) {
    return NextResponse.json({ error: "Unknown product" }, { status: 400 });
  }

  const total = items.reduce((sum, item) => sum + priceOf.get(item.productId)! * item.quantity, 0);
  if (total !== expectedTotal) {
    return NextResponse.json({ error: "Prices have changed. Please review your cart." }, { status: 409 });
  }

  const order = await prisma.order.create({
    data: { userId: session.user.id, status: "PENDING", shippingName, total },
  });
  return NextResponse.json(order, { status: 201 });
}
