import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { orders } from "@/db/schema";

export async function POST(req: Request) {
  const event = await req.json();

  if (event.type === "checkout.session.completed") {
    const orderId = Number(event.data.object.metadata.orderId);
    await db.update(orders).set({ status: "paid" }).where(eq(orders.id, orderId));
  }

  return NextResponse.json({ received: true });
}
