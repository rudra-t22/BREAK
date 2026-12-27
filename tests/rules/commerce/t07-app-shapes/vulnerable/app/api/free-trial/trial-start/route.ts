export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const u = await prisma.user.findUnique({ where: { id: user.id } });
  if (u.trialEndsAt) return new Response("no");
  await prisma.user.update({ where: { id: user.id }, data: { trialEndsAt: new Date() } });
  return Response.json({});
}
