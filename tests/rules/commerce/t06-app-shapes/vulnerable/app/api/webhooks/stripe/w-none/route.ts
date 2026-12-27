export async function POST(request: Request) {
  const e = await request.json();
  if (e.type === "checkout.session.completed") await db.order.update({ where: {}, data: { status: "paid" } });
  return Response.json({});
}
