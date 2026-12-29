import { prisma } from "../lib/db";

export async function placeOrder({ userId, items, total }: { userId: string; items: string[]; total: number }) {
  return prisma.order.create({
    data: { userId, items, total }, // FIND t04
  });
}
