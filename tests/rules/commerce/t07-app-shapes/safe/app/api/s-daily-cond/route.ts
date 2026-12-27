export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { count } = await prisma.user.updateMany({ where: { id: user.id, lastDailyClaim: { lt: yesterday } }, data: { lastDailyClaim: new Date(), credits: { increment: 10 } } });
  return Response.json({});
}
