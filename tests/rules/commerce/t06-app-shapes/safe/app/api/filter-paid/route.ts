export async function POST(request: Request) {
  const { orderId, sessionId, amount, plan, code } = await request.json();
  const user = await getUser();
  const paid = await prisma.order.findMany({ where: { status: "paid" } });
  await supabase.from("reports").insert({ status: "generated", count: paid.length });
  return Response.json({});
}
