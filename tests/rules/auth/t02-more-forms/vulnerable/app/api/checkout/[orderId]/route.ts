export async function POST(req: Request, context: { params: Promise<{ orderId: string }> }) {
  const orderId = (await context.params).orderId;
  try {
    const order = await prisma.order.findUniqueOrThrow({ where: { id: orderId } });
    await prisma.$transaction(async (tx) => {
      await tx.order.update({ where: { id: order.id }, data: { status: "paid" } });
    });
  } catch {}
}
