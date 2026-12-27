export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const c = await prisma.coupon.findUnique({ where: { code } });
  if (c.used >= c.limit) return new Response("no");
  await prisma.order.create({ data: { total: 1 } });
  await prisma.coupon.update({ where: { id: c.id }, data: { used: { increment: 1 } } });
  return Response.json({});
}
