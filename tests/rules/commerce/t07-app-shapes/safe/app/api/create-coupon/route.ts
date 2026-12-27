export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.coupon.create({ data: { code, maxUses: 10, usedCount: 0, active: true } });
  return Response.json({});
}
