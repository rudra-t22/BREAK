export async function POST(_: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await requireUser();
  const { id } = await params;
  const order = await prisma.order.findFirst({ where: { id, userId: user.id } });
  if (!order || order.total === 0) return Response.json({ error: "nothing to pay" }, { status: 400 });
  await prisma.order.update({ where: { id: order.id }, data: { status: "paid" } });
  return Response.json({ ok: true });
}
