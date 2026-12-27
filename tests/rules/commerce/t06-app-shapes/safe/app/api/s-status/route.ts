export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const s = await stripe.checkout.sessions.retrieve(sessionId);
  if (s.payment_status !== "paid") return new Response("no", { status: 402 });
  await prisma.order.update({ where: { id: s.metadata.orderId }, data: { status: "paid" } });
  return Response.json({});
}
