import { eq, sql } from "drizzle-orm";
import { db } from "./db";
import { orders, products } from "./schema";

export async function placeOrder(buyerId: string, productId: number, quantity: number) {
  const [product] = await db.select().from(products).where(eq(products.id, productId));
  if (!product || !product.listed || product.stock < quantity) return null;
  await db
    .update(products)
    .set({ stock: sql`${products.stock} - ${quantity}` })
    .where(eq(products.id, productId));
  const [order] = await db
    .insert(orders)
    .values({ buyerId, productId, quantity, totalCents: product.priceCents * quantity })
    .returning();
  return order;
}

export async function refundOrder(orderId: number) {
  const [order] = await db
    .update(orders)
    .set({ status: "refunded" })
    .where(eq(orders.id, orderId))
    .returning();
  return order;
}
