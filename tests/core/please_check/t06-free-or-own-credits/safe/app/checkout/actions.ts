"use server";
export async function finishFreeOrder(orderId: string) {
  const order = await db.order.findUniqueOrThrow({ where: { id: orderId } });
  if (order.totalCents > 0) throw new Error("This order has to be paid");
  await db.order.update({ where: { id: order.id }, data: { paid: true } });
}
