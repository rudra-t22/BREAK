export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const { count } = await prisma.coupon.updateMany({ where: { code, usedCount: { lt: max } }, data: { usedCount: { increment: 1 } } });
  if (!count) return new Response("no");
  await prisma.user.update({ where: { id: user.id }, data: { credits: { increment: 5 } } });
  return Response.json({});
}
