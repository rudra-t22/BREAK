export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await prisma.order.create({ data: { userId, items, status: "paid" } });
  return Response.json({});
}
