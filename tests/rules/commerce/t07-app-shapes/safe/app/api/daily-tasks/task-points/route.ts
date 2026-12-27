export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { count } = await prisma.task.updateMany({ where: { id: orderId, completedAt: null }, data: { completedAt: new Date() } });
  if (count) await prisma.user.update({ where: { id: user.id }, data: { points: { increment: 5 } } });
  return Response.json({});
}
