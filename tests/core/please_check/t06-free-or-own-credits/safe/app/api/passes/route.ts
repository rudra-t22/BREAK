export async function POST(request: Request) {
  const me = await requireUser();
  const { passId } = await request.json();
  const pass = await prisma.pass.findUniqueOrThrow({ where: { id: passId } });
  const account = await prisma.account.findUniqueOrThrow({ where: { userId: me.id } });
  if (account.credits < pass.price) return Response.json({ error: "Not enough credits" }, { status: 402 });
  await prisma.account.update({ where: { id: account.id }, data: { credits: account.credits - pass.price } });
  await prisma.purchase.create({ data: { userId: me.id, passId, status: "paid" } });
  return Response.json({ ok: true });
}
