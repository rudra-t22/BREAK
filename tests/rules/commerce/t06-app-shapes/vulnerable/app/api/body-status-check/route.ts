export async function POST(request: Request) {
  const body = await request.json();
  if (body.status === "COMPLETED") {
    await prisma.order.update({ where: { id: body.orderId }, data: { status: "paid" } });
  }
  return Response.json({});
}
