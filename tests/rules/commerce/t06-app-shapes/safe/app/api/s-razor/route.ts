export async function POST(request: Request) {
  const { razorpay_order_id: oid, razorpay_signature } = await request.json();
  const expected = crypto.createHmac("sha256", process.env.RAZORPAY_SECRET).update(oid).digest("hex");
  if (expected !== razorpay_signature) return new Response("no");
  await prisma.order.update({ where: { oid }, data: { status: "paid" } });
  return Response.json({});
}
