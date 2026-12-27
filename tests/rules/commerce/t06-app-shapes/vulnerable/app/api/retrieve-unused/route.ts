export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const session = await stripe.checkout.sessions.retrieve(sessionId);
  await db.order.update({ where: { id: session.metadata.orderId }, data: { status: "paid" } });
  return Response.json({});
}
