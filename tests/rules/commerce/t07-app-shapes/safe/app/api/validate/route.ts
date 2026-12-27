export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const c = await prisma.coupon.findUnique({ where: { code } });
  return Response.json({ valid: !!c && !c.used });
  return Response.json({});
}
