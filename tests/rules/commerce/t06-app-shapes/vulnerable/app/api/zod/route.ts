export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const data = checkoutSchema.parse(await request.json());
  await prisma.order.create({ data: { ...data, status: "PAID" } });
  return Response.json({});
}
