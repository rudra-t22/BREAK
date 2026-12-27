export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await prisma.subscription.create({ data: { userId, plan: "pro", status: "trialing", trialEndsAt: new Date() } });
  return Response.json({});
}
