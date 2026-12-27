export async function POST(request: Request) {
  const e = await request.json();
  const ok = verifyPaddleSignature(request, e);
  console.log(ok);
  await db.order.update({ where: {}, data: { status: "paid" } });
  return Response.json({});
}
