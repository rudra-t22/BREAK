export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const capture = await capturePayPalOrder(orderId);
  if (capture.status === "COMPLETED") await prisma.order.update({ where: { orderId }, data: { status: "paid" } });
  return Response.json({});
}
