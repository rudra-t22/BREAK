export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await prisma.user.update({ where: { id: userId }, data: { credits: { decrement: amount } } });
  return Response.json({});
}
