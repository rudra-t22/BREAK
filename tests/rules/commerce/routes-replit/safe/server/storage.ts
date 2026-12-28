import { db } from "./db";
import { coupons, orders, users } from "@shared/schema";
import { and, eq, isNull, sql } from "drizzle-orm";

export class DatabaseStorage {
  async updateOrder(id: string, updates: Partial<Order>) {
    const [order] = await db.update(orders).set(updates).where(eq(orders.id, id)).returning();
    return order;
  }

  async updateOrderStatus(id: string, status: string) {
    await db.update(orders).set({ status }).where(eq(orders.id, id));
  }

  async getCoupon(code: string) {
    const [coupon] = await db.select().from(coupons).where(eq(coupons.code, code));
    return coupon;
  }

  async useCoupon(id: string) {
    const [coupon] = await db
      .update(coupons)
      .set({ usedAt: new Date() })
      .where(and(eq(coupons.id, id), isNull(coupons.usedAt)))
      .returning();
    return coupon;
  }
}

export const storage = new DatabaseStorage();
