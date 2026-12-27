export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const session = await auth();
  if (session.user.role !== "ADMIN") return new Response("no");
  await prisma.order.update({ where: { id: orderId }, data: { status: "paid" } });
  return Response.json({});
}
