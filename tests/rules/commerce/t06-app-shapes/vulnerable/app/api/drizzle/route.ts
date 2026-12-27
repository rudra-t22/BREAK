export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  await db.update(orders).set({ status: "paid", paidAt: new Date() }).where(eq(orders.id, orderId));
  return Response.json({});
}
