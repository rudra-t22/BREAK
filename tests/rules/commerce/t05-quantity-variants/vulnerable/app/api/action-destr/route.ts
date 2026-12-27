"use server";
export async function buy({ productId, quantity }: { productId: string; quantity: number }) {
  const product = await prisma.product.findUnique({ where: { id: productId } });
  await prisma.order.create({ data: { total: product.price * quantity } });
}
