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
    await db.update(coupons).set({ usedAt: new Date() }).where(eq(coupons.id, id));
  }
}

export const storage = new DatabaseStorage();
