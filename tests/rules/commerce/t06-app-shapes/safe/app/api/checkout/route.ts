export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const order = await prisma.order.create({ data: { userId: user.id, total: 10, status: "PENDING", paymentStatus: "unpaid" } });
  const s = await stripe.checkout.sessions.create({ metadata: { orderId: order.id }, mode: "payment" });
  return Response.json({});
}
