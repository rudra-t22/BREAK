import { prisma } from "./prisma";

export async function fulfilOrder(orderId: string, userId: string) {
  const order = await prisma.order.update({
    where: { id: orderId, userId },
    data: { status: "PAID", fulfilledAt: new Date() },
  });
  return order;
}
