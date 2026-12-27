export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  if (!sessionId) return new Response("no");
  await prisma.user.update({ where: { id: user.id }, data: { isPremium: true, stripeSessionId: sessionId } });
  return Response.json({});
}
