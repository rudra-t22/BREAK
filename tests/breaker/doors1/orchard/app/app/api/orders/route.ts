import { desc, eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { placeOrder } from "@/lib/orders";
import { orders } from "@/lib/schema";
import { orderInput } from "@/lib/validation";

export const GET = guarded(async () => {
  const userId = await requireUser();
  const rows = await db
    .select()
    .from(orders)
    .where(eq(orders.buyerId, userId))
    .orderBy(desc(orders.createdAt));
  return NextResponse.json(rows);
});

export const POST = guarded(async (request: Request) => {
  const userId = await requireUser();
  const { productId, quantity } = orderInput.parse(await request.json());
  const order = await placeOrder(userId, productId, quantity);
  if (!order) return NextResponse.json({ error: "Out of stock" }, { status: 409 });
  return NextResponse.json(order, { status: 201 });
});
