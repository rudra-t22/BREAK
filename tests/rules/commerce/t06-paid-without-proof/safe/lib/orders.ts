import { prisma } from "@/lib/prisma";

// Called by the webhook after it has checked the signature.
export async function markOrderPaid(id: string) {
  await prisma.order.update({ where: { id }, data: { status: "paid" } });
}
