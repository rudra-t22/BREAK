export async function POST(request: Request) {
  const { id } = await request.json();
  const p = await mollie.payments.get(id);
  if (p.status === "paid") await db.order.update({ where: {}, data: { status: "paid" } });
  return Response.json({});
}
