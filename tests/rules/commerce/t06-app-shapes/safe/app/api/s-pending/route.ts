export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await prisma.order.create({ data: { userId, status: "pending", paid: false, plan: "free" } });
  return Response.json({});
}
