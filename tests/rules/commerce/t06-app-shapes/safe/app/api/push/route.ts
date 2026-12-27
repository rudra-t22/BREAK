export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  await prisma.pushSubscription.upsert({ where: { endpoint }, create: { endpoint, status: "active" }, update: { status: "active" } });
  return Response.json({});
}
