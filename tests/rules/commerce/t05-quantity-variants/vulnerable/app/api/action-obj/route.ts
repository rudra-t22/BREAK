"use server";
export async function order(input: { productId: string; quantity: number }) {
  const product = await getProduct(input.productId);
  const total = product.priceCents * input.quantity;
  await db.order.create({ data: { total } });
}
