import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { guarded, requireUser } from "@/lib/auth";
import { db } from "@/lib/db";
import { orders } from "@/lib/schema";

export const GET = guarded(
  async (_request: Request, { params }: { params: Promise<{ id: string }> }) => {
    const userId = await requireUser();
    const { id } = await params;
    const [order] = await db.select().from(orders).where(eq(orders.id, Number(id)));
    if (!order || order.buyerId !== userId) {
      return NextResponse.json({ error: "Not found" }, { status: 404 });
    }
    return NextResponse.json(order);
  },
);
