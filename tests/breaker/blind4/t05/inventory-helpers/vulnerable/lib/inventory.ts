import { prisma } from "@/lib/prisma";

export async function recordSale(sellerId: string, sku: string, qty: number) {
  return prisma.product.update({
    where: { sku_sellerId: { sku, sellerId } },
    data: { stock: { decrement: qty } },
  });
}

export async function lineTotal(productId: string, count: number) {
  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  return product.priceCents * count;
}

export async function writeOff(sellerId: string, sku: string, amount: number, reason: string) {
  await prisma.stockMovement.create({
    data: { sellerId, sku, reason, units: amount },
  });
}
