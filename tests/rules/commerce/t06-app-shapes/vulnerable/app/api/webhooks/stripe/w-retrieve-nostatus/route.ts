export async function POST(request: Request) {
  const e = await request.json();
  const s = await stripe.checkout.sessions.retrieve(e.data.object.id);
  await db.order.update({ where: { id: s.metadata.id }, data: { status: "paid" } });
  return Response.json({});
}
