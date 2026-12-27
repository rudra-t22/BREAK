export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await requireUser();
  await prisma.order.update({ where: { id: orderId }, data: { status: "refunded", paid: false } });
  return Response.json({});
}
