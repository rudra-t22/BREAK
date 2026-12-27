export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const u = await prisma.user.findUnique({ where: { id: user.id } });
  if (Date.now() - u.lastDailyClaim < 86400000) return new Response("no");
  await prisma.user.update({ where: { id: user.id }, data: { credits: { increment: 10 }, lastDailyClaim: new Date() } });
  return Response.json({});
}
