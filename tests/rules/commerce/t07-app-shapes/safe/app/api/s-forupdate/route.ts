export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.$transaction(async (tx) => {
    const [c] = await tx.$queryRaw`SELECT * FROM coupons WHERE code = ${code} FOR UPDATE`;
    if (c.used) throw new Error();
    await tx.coupon.update({ where: { code }, data: { used: true } });
  });
  return Response.json({});
}
