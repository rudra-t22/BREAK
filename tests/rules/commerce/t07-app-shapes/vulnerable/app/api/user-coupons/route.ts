export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await db.insert(userCoupons).values({ userId: user.id, code });
  return Response.json({});
}
