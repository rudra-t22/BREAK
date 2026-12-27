export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await prisma.task.update({ where: { id: orderId }, data: { status: "completed", completedAt: new Date() } });
  return Response.json({});
}
