"use server";

import { revalidatePath } from "next/cache";
import { and, eq } from "drizzle-orm";
import { auth } from "@/auth";
import { db } from "@/db";
import { orders } from "@/db/schema";

export async function markShipped(orderId: number) {
  const session = await auth();
  if (!session?.isStaff) throw new Error("Staff only");

  await db.update(orders).set({ status: "shipped" }).where(and(eq(orders.id, orderId), eq(orders.status, "paid")));
  revalidatePath("/admin/orders");
}
