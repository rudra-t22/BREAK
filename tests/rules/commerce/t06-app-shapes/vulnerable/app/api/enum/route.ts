export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.order.update({ where: { id: orderId }, data: { status: OrderStatus.PAID } });
  return Response.json({});
}
