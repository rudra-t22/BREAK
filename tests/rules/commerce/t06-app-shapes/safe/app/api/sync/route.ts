export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const intent = await stripe.paymentIntents.retrieve(sessionId);
  await prisma.order.update({ where: { id: orderId }, data: { paymentStatus: intent.status } });
  return Response.json({});
}
